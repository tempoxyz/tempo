//! Exercise the sorted import and the same incremental trie tables as a v3 node.

use alloy_primitives::{B256, U256};
use reth_db::{
    DatabaseEnv,
    mdbx::{DatabaseArguments, DatabaseEnvKind},
};
use reth_db_api::{
    cursor::{DbCursorRO, DbDupCursorRO},
    database::Database,
    models::ClientVersion,
    tables::{HashedStorages, PackedStoragesTrie},
    transaction::{DbTx, DbTxMut},
};
use reth_primitives_traits::StorageEntry;
use reth_tempodb::{BulkSlabWriter, TempoDbConfig, TempoDbEnv};
use reth_trie_common::{
    BranchNodeCompact, Nibbles, PackedStorageTrieEntry, PackedStoredNibblesSubKey,
};
use tempfile::TempDir;

const ACCOUNT: B256 = B256::repeat_byte(0xff);
const ROWS: u32 = 8192;

fn entry(n: u32) -> StorageEntry {
    let mut key = B256::ZERO;
    key[..4].copy_from_slice(&n.to_be_bytes());
    StorageEntry {
        key,
        value: U256::from(n + 1),
    }
}

fn node(n: u32) -> PackedStorageTrieEntry {
    PackedStorageTrieEntry {
        nibbles: PackedStoredNibblesSubKey::from(Nibbles::unpack(n.to_be_bytes())),
        node: BranchNodeCompact::new(3, 1, 1, vec![B256::from(U256::from(n))], None),
    }
}

fn compare_slots(a: &impl DbTx, b: &impl DbTx) -> eyre::Result<()> {
    let mut lhs = a.cursor_dup_read::<HashedStorages>()?;
    let mut rhs = b.cursor_dup_read::<HashedStorages>()?;
    // A mix of exact hits and the successor of an absent key, including
    // the last row of a page and the boundary between slabs.
    for i in 0..=ROWS {
        let key = entry(i).key;
        let expected = lhs.seek_by_key_subkey(ACCOUNT, key)?;
        assert_eq!(rhs.seek_by_key_subkey(ACCOUNT, key)?, expected, "slot {i}");
        if expected.is_some() {
            assert_eq!(rhs.next_dup_val()?, lhs.next_dup_val()?, "after slot {i}");
        }
    }
    assert_eq!(
        lhs.walk(None)?.collect::<Result<Vec<_>, _>>()?,
        rhs.walk(None)?.collect::<Result<Vec<_>, _>>()?,
    );
    Ok(())
}

#[test]
fn bulk_import_and_pinned_reads_match_mdbx_through_compaction() -> eyre::Result<()> {
    let source = TempDir::new()?;
    let target = TempDir::new()?;
    let mut db = DatabaseEnv::open(
        source.path(),
        DatabaseEnvKind::RW,
        DatabaseArguments::new(ClientVersion::default()),
    )?;
    db.create_tables()?;
    let bulk = BulkSlabWriter::new(target.path())?;
    let tx = db.tx_mut()?;
    // Slab IDs reflect worker completion order rather than lexicographic order.
    for part in [2, 0, 3, 1] {
        let range = part * ROWS / 4..(part + 1) * ROWS / 4;
        let slots = range.clone().step_by(2).map(|i| (ACCOUNT, entry(i)));
        let nodes = range.step_by(2).map(|i| (ACCOUNT, node(i)));
        for (addr, value) in slots.clone() {
            tx.put::<HashedStorages>(addr, value)?;
        }
        for (addr, value) in nodes.clone() {
            tx.put::<PackedStoragesTrie>(addr, value)?;
        }
        assert_eq!(
            bulk.write_sorted::<HashedStorages>(slots)?,
            u64::from(ROWS / 8)
        );
        assert_eq!(
            bulk.write_sorted::<PackedStoragesTrie>(nodes)?,
            u64::from(ROWS / 8)
        );
    }
    tx.commit()?;
    bulk.finish()?;
    let config = TempoDbConfig::default()
        .with_skip_trie_writes(false)
        .with_o_direct(false)
        .with_l1_compaction_trigger(0)
        .with_checkpoint_interval_commits(1);
    let env = TempoDbEnv::open_with_config(target.path(), config.clone())?;
    let pinned = env.tx()?;
    let original = db.tx()?;
    compare_slots(&original, &pinned)?;

    let mut left = original.cursor_dup_read::<PackedStoragesTrie>()?;
    let mut right = pinned.cursor_dup_read::<PackedStoragesTrie>()?;
    for i in 0..=ROWS {
        let path = node(i).nibbles;
        assert_eq!(
            left.seek_by_key_subkey(ACCOUNT, path.clone())?,
            right.seek_by_key_subkey(ACCOUNT, path)?,
            "trie key {i}"
        );
    }

    for offset in [0, 2, 4] {
        let a = db.tx_mut()?;
        let b = env.tx_mut()?;
        for i in (offset..ROWS).step_by(8) {
            assert!(a.delete::<HashedStorages>(ACCOUNT, Some(entry(i)))?);
            assert!(b.delete::<HashedStorages>(ACCOUNT, Some(entry(i)))?);
            a.put::<HashedStorages>(ACCOUNT, entry(i + 1))?;
            b.put::<HashedStorages>(ACCOUNT, entry(i + 1))?;
        }
        let mut wa = a.cursor_dup_write::<HashedStorages>()?;
        let mut wb = b.cursor_dup_write::<HashedStorages>()?;
        for i in (0..ROWS).step_by(11) {
            let key = entry(i).key;
            assert_eq!(
                wa.seek_by_key_subkey(ACCOUNT, key)?,
                wb.seek_by_key_subkey(ACCOUNT, key)?
            );
        }
        drop((wa, wb));
        a.commit()?;
        b.commit()?;
        compare_slots(&db.tx()?, &env.tx()?)?;
    }
    env.wait_background()?;
    let compacted = env.compact()?.expect("new checkpoints above the base");
    assert!(compacted.tombstones_dropped > 0);
    compare_slots(&original, &pinned)?;
    assert_eq!(right.first()?, left.first()?);
    drop((left, right, original, pinned));
    let latest = db.tx()?;
    compare_slots(&latest, &env.tx()?)?;
    drop(env);
    let reopened = TempoDbEnv::open_with_config(target.path(), config)?;
    compare_slots(&latest, &reopened.tx()?)?;
    Ok(())
}

#[test]
fn clear_and_reinsert_do_not_change_an_inflight_read() -> eyre::Result<()> {
    let dir = TempDir::new()?;
    let env = TempoDbEnv::open(dir.path())?;
    let tx = env.tx_mut()?;
    tx.put::<HashedStorages>(ACCOUNT, entry(2))?;
    tx.put::<HashedStorages>(ACCOUNT, entry(4))?;
    tx.commit()?;
    let old = env.tx()?;
    let mut previous = old.cursor_dup_read::<HashedStorages>()?;
    let tx = env.tx_mut()?;
    tx.clear::<HashedStorages>()?;
    tx.put::<HashedStorages>(ACCOUNT, entry(3))?;
    let mut writer = tx.cursor_dup_write::<HashedStorages>()?;
    assert_eq!(
        writer.seek_by_key_subkey(ACCOUNT, entry(1).key)?,
        Some(entry(3))
    );
    assert_eq!(writer.seek_by_key_subkey(ACCOUNT, entry(4).key)?, None);
    drop(writer);
    tx.commit()?;
    env.checkpoint()?;
    assert_eq!(previous.first()?, Some((ACCOUNT, entry(2))));
    assert_eq!(previous.next_dup_val()?, Some(entry(4)));
    assert_eq!(previous.next_dup_val()?, None);
    let mut current = env.tx()?.cursor_dup_read::<HashedStorages>()?;
    assert_eq!(current.first()?, Some((ACCOUNT, entry(3))));
    assert_eq!(current.next_dup_val()?, None);
    Ok(())
}
