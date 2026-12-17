//! Shapes the TIP-403 registry's L1 storage trie so two absent receive-policy slots prove through
//! an extension node and through a branch's empty child, and prints the recipients as JSON, for
//! deposits that make a Zone verify both proof shapes. It whitelists two ground accounts on a new
//! policy, whose `policy_set` keys share a trie path prefix and so hang below an extension.
//!
//! On the Zone, it approves two ground spenders whose pathUSD allowance keys hang below an
//! extension, then sets and clears an allowance diverging inside it within one block. That block
//! writes zero to a slot absent at an extension, which provers before reth#28671 can only apply
//! when the witness keeps the extension's child.

use alloy::{
    primitives::{Address, B256, U256, keccak256},
    providers::{Provider, ProviderBuilder},
    rpc::types::EIP1186AccountProofResponse,
};
use alloy_rlp::Decodable as _;
use alloy_trie::{Nibbles, nodes::TrieNode};
use eyre::{OptionExt as _, WrapErr as _, ensure};
use tempo_alloy::TempoNetwork;
use tempo_contracts::precompiles::{ITIP20, ITIP403Registry as TIP403Registry};
use tempo_precompiles::{
    PATH_USD_ADDRESS, TIP403_REGISTRY_ADDRESS, storage::StorageKey, tip20::tip20_slots,
    tip403_registry::tip403_registry_slots,
};

use crate::zone_utils::{check, normalize_http_rpc, parse_private_key};

/// Nibbles the two whitelisted keys share: an extension spans the last ones.
const PREFIX: usize = 3;

/// Nibbles the two Zone allowance keys share: deep enough that no other Zone pathUSD key does.
const ZONE_PREFIX: usize = 6;

/// Gas limit for the free Zone approvals.
const ZONE_GAS: u64 = 1_000_000;

#[derive(Debug, clap::Parser)]
pub(crate) struct WitnessShapes {
    /// L1 RPC URL that receives the policy transactions and serves the registry proofs.
    #[arg(long, env = "L1_RPC_URL")]
    l1_rpc_url: String,

    /// Zone RPC URL that receives the allowance transactions and serves the pathUSD proofs.
    #[arg(long, env = "ZONE_RPC_URL")]
    zone_rpc_url: String,

    /// Private key (hex) that creates the policy, whitelists the ground accounts and approves.
    #[arg(long, env = "PRIVATE_KEY", hide_env_values = true)]
    private_key: String,
}

/// The storage trie path of a slot.
fn path(slot: U256) -> Nibbles {
    Nibbles::unpack(keccak256(B256::from(slot)))
}

/// The last node of each storage proof, with a timeout so a stuck RPC fails the step.
async fn proof_ends<N: alloy::network::Network>(
    provider: &impl Provider<N>,
    address: Address,
    slots: Vec<B256>,
) -> eyre::Result<Vec<TrieNode>> {
    let proof: EIP1186AccountProofResponse = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        provider.get_proof(address, slots),
    )
    .await
    .wrap_err("timed out reading proofs")?
    .wrap_err("failed to read proofs")?;
    proof
        .storage_proof
        .iter()
        .map(|storage| {
            // Leaves at this depth encode to at least 32 bytes, so none is inlined into its
            // branch: a proof ending at a branch means the selected child is empty.
            let end = storage.proof.last().ok_or_eyre("empty proof")?;
            TrieNode::decode(&mut end.as_ref()).wrap_err("invalid proof node")
        })
        .collect()
}

/// The first ground address, from seed, whose slot path satisfies accept.
fn grind(seed: u64, slot: impl Fn(Address) -> U256, accept: impl Fn(&Nibbles) -> bool) -> Address {
    (0u64..)
        .map(|i| Address::from_word(keccak256([seed.to_be_bytes(), i.to_be_bytes()].concat())))
        .find(|address| accept(&path(slot(*address))))
        .expect("an unbounded search finds a match")
}

impl WitnessShapes {
    pub(crate) async fn run(self) -> eyre::Result<()> {
        let signer = parse_private_key(&self.private_key)?;
        let admin = signer.address();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .wallet(signer)
            .connect(&normalize_http_rpc(&self.l1_rpc_url))
            .await?;
        let registry = TIP403Registry::new(TIP403_REGISTRY_ADDRESS, &provider);
        let receipt = registry
            .createPolicy(admin, TIP403Registry::PolicyType::WHITELIST)
            .send_sync()
            .await?;
        check(&receipt, "createPolicy(whitelist)")?;
        let policy_id = receipt
            .decoded_log::<TIP403Registry::PolicyCreated>()
            .map(|event| event.policyId)
            .ok_or_eyre("no PolicyCreated event")?;
        let policy_slot = policy_id.mapping_slot(tip403_registry_slots::POLICY_SET);
        let whitelisted = |account: Address| account.mapping_slot(policy_slot);
        let receive =
            |account: Address| account.mapping_slot(tip403_registry_slots::RECEIVE_POLICIES);

        // Both keys share the prefix and part at its next nibble, so the trie keeps a branch
        // there below an extension, unless an existing key shares it: the proofs catch that.
        let first = grind(0, whitelisted, |_| true);
        let prefix = path(whitelisted(first));
        let shares = |p: &Nibbles, len: usize| p.common_prefix_length(&prefix) >= len;
        let second = grind(1, whitelisted, |p| {
            shares(p, PREFIX) && p.get_unchecked(PREFIX) != prefix.get_unchecked(PREFIX)
        });
        let children = [
            prefix.get_unchecked(PREFIX),
            path(whitelisted(second)).get_unchecked(PREFIX),
        ];
        // Diverging inside the extension ends at it; below it, an unused nibble is empty.
        let extension = grind(2, receive, |p| {
            shares(p, PREFIX - 1) && p.get_unchecked(PREFIX - 1) != prefix.get_unchecked(PREFIX - 1)
        });
        let empty_child = grind(3, receive, |p| {
            shares(p, PREFIX) && !children.contains(&p.get_unchecked(PREFIX))
        });
        for account in [first, second] {
            let receipt = registry
                .modifyPolicyWhitelist(policy_id, account, true)
                .send_sync()
                .await?;
            check(&receipt, "modifyPolicyWhitelist")?;
        }
        let slots = [extension, empty_child]
            .map(|r| B256::from(receive(r)))
            .to_vec();
        let ends = proof_ends(&provider, TIP403_REGISTRY_ADDRESS, slots).await?;
        ensure!(
            matches!(
                ends.as_slice(),
                [TrieNode::Extension(_), TrieNode::Branch(_)]
            ),
            "an existing registry key shares the ground prefix"
        );
        let zone_block = self.clear_absent_allowance(admin).await?;
        println!(
            "{}",
            serde_json::json!({ "recipients": [extension, empty_child], "zone_block": zone_block })
        );
        Ok(())
    }

    /// Approves two spenders whose allowance keys share `ZONE_PREFIX` nibbles, then sets and
    /// clears, in one Zone block, an allowance diverging inside their extension. Returns the block.
    async fn clear_absent_allowance(&self, owner: Address) -> eyre::Result<u64> {
        let zone = ProviderBuilder::new()
            .wallet(parse_private_key(&self.private_key)?)
            .connect(&normalize_http_rpc(&self.zone_rpc_url))
            .await?;
        let token = ITIP20::new(PATH_USD_ADDRESS, &zone);
        let owner_slot = owner.mapping_slot(tip20_slots::ALLOWANCES);
        let allowance = |spender: Address| spender.mapping_slot(owner_slot);
        let first = grind(4, allowance, |_| true);
        let prefix = path(allowance(first));
        let shares = |p: &Nibbles, len| p.common_prefix_length(&prefix) == len;
        let second = grind(5, allowance, |p| shares(p, ZONE_PREFIX));
        let split = grind(6, allowance, |p| shares(p, ZONE_PREFIX - 2));
        let approve = async |spender, amount, nonce| {
            token
                .approve(spender, U256::from(amount))
                .nonce(nonce)
                .gas_price(0)
                .gas(ZONE_GAS)
                .send()
                .await
                .map(|pending| pending.with_timeout(Some(std::time::Duration::from_secs(60))))
        };
        let mut nonce = zone.get_transaction_count(owner).await?;
        for spender in [first, second] {
            let receipt = approve(spender, 1, nonce).await?.get_receipt().await?;
            check(&receipt, "Zone approve")?;
            nonce += 1;
        }
        let ends = proof_ends(&zone, PATH_USD_ADDRESS, vec![B256::from(allowance(split))]).await?;
        ensure!(
            matches!(ends.as_slice(), [TrieNode::Extension(_)]),
            "an existing Zone pathUSD key shares the ground prefix"
        );
        // Sent back to back so the builder usually takes both: retry when they land apart.
        for _ in 0..5 {
            let set = approve(split, 1, nonce).await?;
            let clear = approve(split, 0, nonce + 1).await?;
            let (set, clear) = (set.get_receipt().await?, clear.get_receipt().await?);
            check(&set, "Zone approve")?;
            check(&clear, "Zone approve")?;
            nonce += 2;
            if set.block_number == clear.block_number {
                return set
                    .block_number
                    .ok_or_eyre("receipt without a block number");
            }
        }
        eyre::bail!("Zone approvals kept landing in different blocks")
    }
}
