//! Which accounts' and orgs' private data a caller may read through the redacted RPC.

use alloy_consensus::BlockHeader as _;
use alloy_eips::BlockNumHash;
use alloy_primitives::{Address, BlockNumber, Bloom, BloomInput, map::AddressHashSet};
use eyre::OptionExt as _;
use parking_lot::Mutex;
use reth_primitives_traits::SealedHeader;
use reth_provider::{ChainSpecProvider, HeaderProvider, ProviderResult};
use reth_storage_api::{BlockReaderIdExt, StateProviderFactory};
use schnellru::{ByLength, LruMap};
use tempo_chainspec::TempoHardforks;
use tempo_contracts::zones::ZONE_IDENTITY_ADDRESS;
use tempo_evm::TempoStateAccess as _;
use tempo_precompiles::storage::StorageActions;
use zone_precompiles::zone_identity::{DelegatedRead, ReadScope, ZoneIdentity};
use zone_rpc::filter::LogScope;

/// Most readers [`ReadableOrgs`] keeps orgs for.
const MAX_CACHED_READERS: u32 = 4096;

/// Most new blocks [`ReadableOrgs`] checks for org changes; past that it forgets its orgs.
const MAX_CHECKED_BLOCKS: u64 = 32;

/// How a reader may read all of an account's private data: balance, nonce, transactions, and logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadAccess {
    /// The reader is the account.
    Own,
    /// `ZoneIdentity.canRead` allows the reader at block `latest`.
    Delegated { latest: BlockNumber },
}

impl ReadAccess {
    /// `reader`'s access to `account`'s data, or `None` if `canRead` denies it at the latest block.
    pub(super) fn check<P>(
        provider: &P,
        reader: Address,
        account: Address,
    ) -> eyre::Result<Option<Self>>
    where
        P: BlockReaderIdExt + StateProviderFactory + ChainSpecProvider<ChainSpec: TempoHardforks>,
    {
        if reader == account {
            return Ok(Some(Self::Own));
        }
        let latest = identity_allows(provider, |identity| identity.can_read(reader, account))?;
        Ok(latest.map(|latest| Self::Delegated { latest }))
    }
}

/// Whether `reader` may read `scope`'s logs at the latest block.
pub(super) fn can_read_logs<P>(provider: &P, reader: Address, scope: LogScope) -> eyre::Result<bool>
where
    P: BlockReaderIdExt + StateProviderFactory + ChainSpecProvider<ChainSpec: TempoHardforks>,
{
    Ok(match scope {
        LogScope::Account(account) => ReadAccess::check(provider, reader, account)?.is_some(),
        LogScope::Org(org) => identity_allows(provider, |identity| {
            identity.allows_read(&DelegatedRead {
                reader,
                scope: ReadScope::Orgs(vec![org]),
            })
        })?
        .is_some(),
    })
}

/// Each recent reader's [`ZoneIdentity::readable_orgs`], so that block views don't scan every org.
///
/// They hold until a block has a `ZoneIdentity` log, which its header's bloom never misses. Each
/// lookup checks the headers from the latest block back to the cached one, so a revocation counts
/// from the block that makes it and a reorg drops the orgs read on the replaced chain.
pub(super) struct ReadableOrgs(Mutex<CachedOrgs>);

struct CachedOrgs {
    /// The block whose state `orgs` match.
    block: BlockNumHash,
    orgs: LruMap<Address, Vec<u64>>,
}

impl ReadableOrgs {
    /// `reader`'s orgs at the block `latest`, read with `scan` if they aren't cached.
    fn get_or_scan<P: HeaderProvider>(
        &self,
        provider: &P,
        latest: &SealedHeader<P::Header>,
        reader: Address,
        scan: impl FnOnce() -> zone_precompiles::Result<Vec<u64>>,
    ) -> eyre::Result<Vec<u64>> {
        {
            let mut cached = self.0.lock();
            cached.advance(provider, latest)?;
            if cached.block == latest.num_hash()
                && let Some(orgs) = cached.orgs.get(&reader)
            {
                return Ok(orgs.clone());
            }
        }
        let orgs = scan()?;
        let mut cached = self.0.lock();
        // Another request may have advanced to a later block during the scan.
        if cached.block == latest.num_hash() {
            cached.orgs.insert(reader, orgs.clone());
        }
        Ok(orgs)
    }
}

impl Default for ReadableOrgs {
    fn default() -> Self {
        Self(Mutex::new(CachedOrgs {
            block: BlockNumHash::default(),
            orgs: LruMap::new(ByLength::new(MAX_CACHED_READERS)),
        }))
    }
}

impl CachedOrgs {
    /// Moves on to `latest`, dropping the orgs if they may differ there. Stays put if `latest` is
    /// not higher: it is from a request that began earlier, or from a reorg not yet as long.
    fn advance<P: HeaderProvider>(
        &mut self,
        provider: &P,
        latest: &SealedHeader<P::Header>,
    ) -> ProviderResult<()> {
        if latest.number() <= self.block.number {
            return Ok(());
        }
        if !self.holds_at(provider, latest)? {
            self.orgs.clear();
        }
        self.block = latest.num_hash();
        Ok(())
    }

    /// Whether `latest` descends from the cached block with no `ZoneIdentity` log since.
    fn holds_at<P: HeaderProvider>(
        &self,
        provider: &P,
        latest: &SealedHeader<P::Header>,
    ) -> ProviderResult<bool> {
        let new_blocks = latest.number() - self.block.number;
        if new_blocks > MAX_CHECKED_BLOCKS {
            return Ok(false);
        }
        let identity = Bloom::from(BloomInput::Raw(ZONE_IDENTITY_ADDRESS.as_slice()));
        let mut header = latest.clone();
        for _ in 0..new_blocks {
            if header.logs_bloom().contains(&identity) {
                return Ok(false);
            }
            if header.parent_hash() == self.block.hash {
                return Ok(true);
            }
            let Some(parent) = provider.sealed_header_by_hash(header.parent_hash())? else {
                return Ok(false);
            };
            header = parent;
        }
        Ok(false)
    }
}

/// `reader` and those of `accounts` whose data `canRead` lets `reader` read at the latest block
/// (see [`ZoneIdentity::readable_accounts`]); only `reader` pre-T15.
pub(super) fn readable_accounts<P>(
    provider: &P,
    readable_orgs: &ReadableOrgs,
    reader: Address,
    accounts: impl IntoIterator<Item = Address>,
) -> eyre::Result<AddressHashSet>
where
    P: BlockReaderIdExt + StateProviderFactory + ChainSpecProvider<ChainSpec: TempoHardforks>,
{
    Ok(with_identity(provider, |latest, identity| {
        let orgs = readable_orgs
            .get_or_scan(provider, latest, reader, || identity.readable_orgs(reader))?;
        Ok(identity.readable_accounts(reader, &orgs, accounts)?)
    })?
    .map_or_else(
        || AddressHashSet::from_iter([reader]),
        |(_, readable)| readable,
    ))
}

/// The latest block's number if `allows` holds for its `ZoneIdentity`; `None` otherwise or pre-T15.
pub(super) fn identity_allows<P>(
    provider: &P,
    allows: impl FnOnce(ZoneIdentity) -> zone_precompiles::Result<bool>,
) -> eyre::Result<Option<BlockNumber>>
where
    P: BlockReaderIdExt + StateProviderFactory + ChainSpecProvider<ChainSpec: TempoHardforks>,
{
    Ok(
        with_identity(provider, |_, identity| Ok(allows(identity)?))?
            .and_then(|(latest, allowed)| allowed.then_some(latest)),
    )
}

/// The latest block's number and what `read` returns for its header and `ZoneIdentity`; `None`
/// pre-T15.
fn with_identity<P, T>(
    provider: &P,
    read: impl FnOnce(&SealedHeader<P::Header>, ZoneIdentity) -> eyre::Result<T>,
) -> eyre::Result<Option<(BlockNumber, T)>>
where
    P: BlockReaderIdExt + StateProviderFactory + ChainSpecProvider<ChainSpec: TempoHardforks>,
{
    let latest = provider.latest_header()?.ok_or_eyre("no latest block")?;
    let spec = provider.chain_spec().tempo_hardfork_at(latest.timestamp());
    if !spec.is_t15() {
        return Ok(None);
    }
    let value = provider
        .state_by_block_hash(latest.hash())?
        .with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
            read(&latest, ZoneIdentity::new())
        })?;
    Ok(Some((latest.number(), value)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;
    use reth_provider::test_utils::MockEthProvider;
    use tempo_contracts::zones::ZONE_INBOX_ADDRESS;
    use tempo_primitives::{TempoHeader, TempoPrimitives};
    use test_case::test_case;

    const READER: Address = Address::repeat_byte(0x01);
    /// `READER`'s orgs when cached, and what a scan finds afterwards.
    const CACHED: [u64; 1] = [1];
    const SCANNED: [u64; 1] = [2];

    type Provider = MockEthProvider<TempoPrimitives>;

    /// Adds a child of `parent` with a log of `emitter`.
    fn add_child(
        provider: &Provider,
        parent: BlockNumHash,
        emitter: Address,
    ) -> SealedHeader<TempoHeader> {
        let header = SealedHeader::seal_slow(TempoHeader {
            inner: Header {
                number: parent.number + 1,
                parent_hash: parent.hash,
                logs_bloom: BloomInput::Raw(emitter.as_slice()).into(),
                ..Default::default()
            },
            ..Default::default()
        });
        provider.add_header(header.hash(), header.clone_header());
        header
    }

    /// A cache holding `CACHED` for `READER`, and the block it is for.
    fn cached(provider: &Provider) -> (ReadableOrgs, SealedHeader<TempoHeader>) {
        let block = add_child(provider, BlockNumHash::default(), ZONE_INBOX_ADDRESS);
        let orgs = ReadableOrgs::default();
        assert_eq!(get(&orgs, provider, &block, &CACHED), CACHED);
        (orgs, block)
    }

    /// `READER`'s orgs at `latest`, which a scan would find to be `scanned`.
    fn get(
        orgs: &ReadableOrgs,
        provider: &Provider,
        latest: &SealedHeader<TempoHeader>,
        scanned: &[u64],
    ) -> Vec<u64> {
        orgs.get_or_scan(provider, latest, READER, || Ok(scanned.to_vec()))
            .unwrap()
    }

    #[test_case(&[] => CACHED.to_vec())]
    #[test_case(&[ZONE_INBOX_ADDRESS] => CACHED.to_vec())]
    #[test_case(&[ZONE_INBOX_ADDRESS; MAX_CHECKED_BLOCKS as usize] => CACHED.to_vec())]
    #[test_case(&[ZONE_INBOX_ADDRESS; MAX_CHECKED_BLOCKS as usize + 1] => SCANNED.to_vec())]
    #[test_case(&[ZONE_IDENTITY_ADDRESS] => SCANNED.to_vec())]
    #[test_case(&[ZONE_IDENTITY_ADDRESS, ZONE_INBOX_ADDRESS] => SCANNED.to_vec())]
    #[test_case(&[ZONE_INBOX_ADDRESS, ZONE_IDENTITY_ADDRESS] => SCANNED.to_vec())]
    fn orgs_hold_until_an_identity_log(new_block_emitters: &[Address]) -> Vec<u64> {
        let provider = Provider::new();
        let (orgs, mut latest) = cached(&provider);
        for emitter in new_block_emitters {
            latest = add_child(&provider, latest.num_hash(), *emitter);
        }
        get(&orgs, &provider, &latest, &SCANNED)
    }

    #[test]
    fn reorg_drops_orgs() {
        let provider = Provider::new();
        let (orgs, _) = cached(&provider);
        let sibling = add_child(&provider, BlockNumHash::default(), Address::ZERO);
        assert_eq!(get(&orgs, &provider, &sibling, &SCANNED), SCANNED);
        let latest = add_child(&provider, sibling.num_hash(), ZONE_INBOX_ADDRESS);
        assert_eq!(get(&orgs, &provider, &latest, &SCANNED), SCANNED);
    }

    #[test]
    fn slow_request_does_not_restore_revoked_orgs() {
        let provider = Provider::new();
        let orgs = ReadableOrgs::default();
        let granted = add_child(&provider, BlockNumHash::default(), ZONE_INBOX_ADDRESS);
        let revoked = add_child(&provider, granted.num_hash(), ZONE_IDENTITY_ADDRESS);
        // The revoking block is read while a request at the block before it still scans.
        let slow = orgs.get_or_scan(&provider, &granted, READER, || {
            assert_eq!(get(&orgs, &provider, &revoked, &[]), [0; 0]);
            Ok(CACHED.to_vec())
        });
        assert_eq!(slow.unwrap(), CACHED);
        assert_eq!(get(&orgs, &provider, &revoked, &SCANNED), [0; 0]);
    }
}
