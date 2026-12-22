//! Which accounts' and orgs' private data a caller may read through the redacted RPC.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::{Address, BlockHash, BlockNumber, map::AddressHashSet};
use eyre::OptionExt as _;
use parking_lot::Mutex;
use reth_provider::ChainSpecProvider;
use reth_storage_api::{BlockReaderIdExt, StateProviderFactory};
use schnellru::{ByLength, LruMap};
use tempo_chainspec::TempoHardforks;
use tempo_evm::TempoStateAccess as _;
use tempo_precompiles::storage::StorageActions;
use zone_precompiles::zone_identity::{DelegatedRead, ReadScope, ZoneIdentity};
use zone_rpc::filter::LogScope;

/// Most readers [`ReadableOrgs`] keeps orgs for.
const MAX_CACHED_READERS: u32 = 4096;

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

/// Each recent reader's [`ZoneIdentity::readable_orgs`] and the block they were read at, so that a
/// reader's further block views at that block don't scan every org.
///
/// Orgs are never reused at another block, even one without `ZoneIdentity` logs: a reader could
/// then tell from its requests' latency which blocks have such logs, which block views hide.
pub(super) struct ReadableOrgs(Mutex<LruMap<Address, (BlockHash, Vec<u64>)>>);

impl ReadableOrgs {
    /// `reader`'s orgs at `block`, read with `scan` if they aren't cached.
    fn get_or_scan(
        &self,
        block: BlockHash,
        reader: Address,
        scan: impl FnOnce() -> zone_precompiles::Result<Vec<u64>>,
    ) -> zone_precompiles::Result<Vec<u64>> {
        if let Some((read_at, orgs)) = self.0.lock().get(&reader)
            && *read_at == block
        {
            return Ok(orgs.clone());
        }
        let orgs = scan()?;
        self.0.lock().insert(reader, (block, orgs.clone()));
        Ok(orgs)
    }
}

impl Default for ReadableOrgs {
    fn default() -> Self {
        Self(Mutex::new(LruMap::new(ByLength::new(MAX_CACHED_READERS))))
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
    Ok(with_identity(provider, |block, identity| {
        let orgs = readable_orgs.get_or_scan(block, reader, || identity.readable_orgs(reader))?;
        identity.readable_accounts(reader, &orgs, accounts)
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
    Ok(with_identity(provider, |_, identity| allows(identity))?
        .and_then(|(latest, allowed)| allowed.then_some(latest)))
}

/// The latest block's number and what `read` returns for its hash and `ZoneIdentity`; `None`
/// pre-T15.
fn with_identity<P, T>(
    provider: &P,
    read: impl FnOnce(BlockHash, ZoneIdentity) -> zone_precompiles::Result<T>,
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
            read(latest.hash(), ZoneIdentity::new())
        })?;
    Ok(Some((latest.number(), value)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orgs_are_reused_only_by_their_reader_at_their_block() {
        let orgs = ReadableOrgs::default();
        let get = |block, reader, scanned: &[u64]| {
            orgs.get_or_scan(block, reader, || Ok(scanned.to_vec()))
                .unwrap()
        };
        let [block, next] = [1, 2].map(BlockHash::repeat_byte);
        let [reader, other] = [3, 4].map(Address::repeat_byte);

        assert_eq!(get(block, reader, &[1]), [1]);
        assert_eq!(get(block, reader, &[2]), [1]);
        assert_eq!(get(block, other, &[2]), [2]);

        assert_eq!(get(next, reader, &[3]), [3]);
        // A slow request at the earlier block doesn't bring its orgs back.
        assert_eq!(get(block, reader, &[1]), [1]);
        assert_eq!(get(next, reader, &[3]), [3]);
    }
}
