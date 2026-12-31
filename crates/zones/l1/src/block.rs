use super::*;
use crate::precompiles::ecies;
use rayon::prelude::*;
use std::collections::{BTreeMap, btree_map::Entry};

/// Avoid blocking and Rayon scheduling overhead for small deposit batches.
const MIN_PARALLEL_DEPOSITS: usize = 10;

/// An L1 block's header paired with the deposits found in that block.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct L1BlockDeposits {
    /// The sealed L1 block header (caches the block hash).
    pub header: SealedHeader<TempoHeader>,
    /// Portal events extracted from this block.
    pub events: L1PortalEvents,
}

impl L1BlockDeposits {
    /// Prepare portal work accumulated across checkpoint-only blocks for one full import.
    pub async fn prepare_many(
        blocks: Vec<Self>,
        encryption_keys: &EncryptionKeyRing,
        portal_address: Address,
    ) -> eyre::Result<PreparedL1Block> {
        let follows_checkpoint_blocks = blocks.len() > 1;
        let mut blocks = blocks.into_iter();
        let first = blocks
            .next()
            .ok_or_else(|| eyre::eyre!("cannot prepare an empty L1 range"))?;
        let mut prepared = first.prepare(encryption_keys, portal_address).await?;
        for block in blocks {
            let next = block.prepare(encryption_keys, portal_address).await?;
            prepared.header = next.header;
            prepared.queued_deposits.extend(next.queued_deposits);
            prepared.decryptions.extend(next.decryptions);
            prepared.symmetric_openings.extend(next.symmetric_openings);
            prepared.recipients.extend(next.recipients);
            prepared.enabled_tokens.extend(next.enabled_tokens);
        }
        eyre::ensure!(
            prepared.queued_deposits.len() <= zone_primitives::constants::DEPOSITS_PER_BUCKET,
            "deposit range exceeds protocol capacity"
        );
        eyre::ensure!(
            prepared.enabled_tokens.len()
                <= zone_primitives::constants::MAX_UNPROCESSED_TOKEN_ENABLEMENTS,
            "outstanding token-enablement suffix exceeds protocol capacity"
        );
        prepared.follows_checkpoint_blocks = follows_checkpoint_blocks;
        Ok(prepared)
    }

    /// Prepare all deposits for the payload builder.
    ///
    /// Decrypts deposits and ABI-encodes the types the `advanceTempo` call expects.
    /// Mint-recipient policy is enforced by upstream TIP-20 after the L1 state is anchored.
    /// The resulting [`PreparedL1Block`] is ready to be passed via payload attributes to the
    /// builder.
    pub async fn prepare(
        self,
        encryption_keys: &EncryptionKeyRing,
        portal_address: Address,
    ) -> eyre::Result<PreparedL1Block> {
        let start = std::time::Instant::now();
        let l1_block_number = self.header.inner.number;
        let (total_deposits, deposits) = (self.events.deposits.len(), self.events.deposits);

        // Resolve keys in deposit order before parallel work so missing-key errors remain stable.
        let mut keys: BTreeMap<U256, k256::SecretKey> = BTreeMap::new();
        let mut encrypted_deposits = 0;
        for deposit in &deposits {
            if let L1Deposit::Deposit(d) = deposit {
                encrypted_deposits += 1;
                if let Entry::Vacant(entry) = keys.entry(d.key_index) {
                    entry.insert(encryption_keys.key(d.key_index)?);
                }
            }
        }

        let prepared = if encrypted_deposits < MIN_PARALLEL_DEPOSITS {
            deposits
                .iter()
                .map(|deposit| prepare_deposit(deposit, &keys, portal_address, l1_block_number))
                .collect::<Vec<_>>()
        } else {
            tokio::task::spawn_blocking(move || {
                deposits
                    .par_iter()
                    .map(|deposit| prepare_deposit(deposit, &keys, portal_address, l1_block_number))
                    .collect::<Vec<_>>()
            })
            .await?
        };

        let mut queued_deposits: Vec<abi::QueuedDeposit> = Vec::with_capacity(prepared.len());
        let mut decryptions: Vec<abi::DecryptionData> = Vec::with_capacity(encrypted_deposits);
        let mut recipients: Vec<Option<Address>> = Vec::with_capacity(encrypted_deposits);
        for (queued, decryption) in prepared {
            queued_deposits.push(queued);
            if let Some((decryption, recipient)) = decryption {
                decryptions.push(decryption);
                recipients.push(recipient);
            }
        }

        // Every symmetric deposit starts unopened; the sequencer opens them with
        // [`PreparedL1Block::open_symmetric_deposits`].
        let symmetric_openings = vec![
            abi::SymmetricOpening::default();
            queued_deposits
                .iter()
                .filter(|queued| queued.depositType == abi::DepositType::SymmetricDeposit)
                .count()
        ];

        let enabled_tokens: Vec<_> = self
            .events
            .enabled_tokens
            .iter()
            .map(|t| t.to_abi())
            .collect();

        let elapsed = start.elapsed();
        info!(
            target: "zone::engine",
            l1_block = l1_block_number,
            total_deposits,
            encrypted = decryptions.len(),
            enabled_tokens = enabled_tokens.len(),
            ?elapsed,
            "Prepared L1 block deposits"
        );

        Ok(PreparedL1Block {
            header: self.header,
            queued_deposits,
            decryptions,
            recipients,
            symmetric_openings,
            enabled_tokens,
            follows_checkpoint_blocks: false,
        })
    }
}

/// An L1 block with deposits fully prepared for the payload builder.
///
/// All ECIES decryption and ABI encoding have been performed.
/// The builder only needs to RLP-encode the header and assemble the `advanceTempo` calldata.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PreparedL1Block {
    /// The sealed L1 block header.
    pub header: SealedHeader<TempoHeader>,
    /// ABI-encoded user deposits and internal withdrawal bounce-backs.
    #[serde(skip)]
    pub queued_deposits: Vec<abi::QueuedDeposit>,
    /// Decryption data for every user deposit submitted for on-chain verification, in order.
    #[serde(skip)]
    pub decryptions: Vec<abi::DecryptionData>,
    /// Decrypted zone recipient of each entry in `decryptions`, or `None` when decryption failed
    /// and the deposit is refunded anyway. Filled by `prepare` for the leader's deposit allowlist.
    #[serde(skip)]
    pub recipients: Vec<Option<Address>>,
    /// TIP-1196 opening of every symmetric deposit in `queued_deposits`, in order. `prepare`
    /// leaves each unopened; [`Self::open_symmetric_deposits`] fills them in.
    #[serde(skip)]
    pub symmetric_openings: Vec<abi::SymmetricOpening>,
    /// Tokens newly enabled for bridging in this block.
    #[serde(skip)]
    pub enabled_tokens: Vec<abi::EnabledToken>,
    /// Whether this is the first full import following checkpoint-only Zone blocks.
    /// Such a block closes the settlement batch containing that prefix, and signals a batch boundary.
    #[serde(skip)]
    pub follows_checkpoint_blocks: bool,
}

impl PreparedL1Block {
    /// Opens every symmetric deposit with `keys`, trying each held key version newest first.
    ///
    /// An opened deposit whose depositor or recipient `admits` rejects is given the canonical
    /// unopened opening instead, so the inbox bounces it to its refund recipient.
    pub fn open_symmetric_deposits(
        &mut self,
        keys: &dyn crate::SymmetricKeyService,
        admits: impl Fn(Address, Address) -> bool,
    ) -> eyre::Result<crate::SymmetricOpeningCounts> {
        let mut counts = crate::SymmetricOpeningCounts::default();
        let mut openings = Vec::with_capacity(self.symmetric_openings.len());
        for queued in &self.queued_deposits {
            if queued.depositType != abi::DepositType::SymmetricDeposit {
                continue;
            }
            let deposit = abi::SymmetricDeposit::abi_decode(&queued.depositData)
                .map_err(|err| eyre::eyre!("decode queued symmetric deposit: {err}"))?;
            let opening = keys.open(&deposit.payload);
            crate::symmetric_keys::record_opening(&opening);
            if !opening.opened {
                counts.unopened += 1;
                openings.push(opening);
            } else if admits(deposit.sender, opening.recipient) {
                counts.opened += 1;
                openings.push(opening);
            } else {
                counts.withheld += 1;
                openings.push(abi::SymmetricOpening::default());
            }
        }
        eyre::ensure!(
            openings.len() == self.symmetric_openings.len(),
            "{} symmetric deposits but {} openings",
            openings.len(),
            self.symmetric_openings.len()
        );
        self.symmetric_openings = openings;
        Ok(counts)
    }
}

/// ABI-encode a single queue entry and, for user deposits, derive the decryption data the on-chain
/// verification expects along with the decrypted recipient, if decryption succeeded.
fn prepare_deposit(
    deposit: &L1Deposit,
    keys: &BTreeMap<U256, k256::SecretKey>,
    portal_address: Address,
    l1_block_number: u64,
) -> (
    abi::QueuedDeposit,
    Option<(abi::DecryptionData, Option<Address>)>,
) {
    let queued = deposit.to_abi_queued_deposit();
    let L1Deposit::Deposit(d) = deposit else {
        return (queued, None);
    };
    let decryption_key = keys
        .get(&d.key_index)
        .expect("every deposit's key index is resolved before decryption");

    // Attempt full ECIES decryption.
    let dec = ecies::decrypt_deposit(
        decryption_key,
        &d.ephemeral_pubkey_x,
        d.ephemeral_pubkey_y_parity,
        &d.ciphertext,
        &d.nonce,
        &d.tag,
        portal_address,
        d.key_index,
        d.sender,
    );

    if let Some(dec) = dec {
        debug!(
            target: "zone::engine",
            l1_block = l1_block_number,
            sender = %d.sender,
            recipient = %dec.to,
            token = %d.token,
            amount = %d.amount,
            "Decrypted deposit"
        );

        return (
            queued,
            Some((
                abi::DecryptionData {
                    sharedSecret: dec.proof.shared_secret,
                    sharedSecretYParity: dec.proof.shared_secret_y_parity,
                    cpProof: dec.proof.cp_proof,
                },
                Some(dec.to),
            )),
        );
    }

    // Full decryption failed — try ECDH proof for on-chain refund.
    let proof = ecies::compute_ecdh_proof(
        decryption_key,
        &d.ephemeral_pubkey_x,
        d.ephemeral_pubkey_y_parity,
    );

    if let Some(proof) = proof {
        warn!(
            target: "zone::payload",
            sender = %d.sender,
            amount = %d.amount,
            "Encrypted deposit decryption failed, providing valid proof for on-chain refund"
        );
        return (
            queued,
            Some((
                abi::DecryptionData {
                    sharedSecret: proof.shared_secret,
                    sharedSecretYParity: proof.shared_secret_y_parity,
                    cpProof: proof.cp_proof,
                },
                None,
            )),
        );
    }

    warn!(
        target: "zone::payload",
        sender = %d.sender,
        amount = %d.amount,
        "Encrypted deposit has invalid ephemeral pubkey, using zeroed DecryptionData"
    );
    (queued, Some((FAILED_DECRYPTION, None)))
}

/// Decryption data whose shared secret is not a curve point, so the inbox's Chaum-Pedersen check
/// fails and the deposit is bounced back to its Tempo refund recipient.
pub const FAILED_DECRYPTION: abi::DecryptionData = abi::DecryptionData {
    sharedSecret: B256::ZERO,
    sharedSecretYParity: 0x02,
    cpProof: abi::ChaumPedersenProof {
        s: B256::ZERO,
        c: B256::ZERO,
    },
};
