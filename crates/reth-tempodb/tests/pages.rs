//! Exercise the sorted import and the same incremental trie tables as a v3 node.

use alloy_primitives::{B256, U256, keccak256, map::B256Set};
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
use reth_trie::{StorageMultiProof, StorageRoot, proof::StorageProof};
use reth_trie_common::{
    BranchNodeCompact, Nibbles, PackedStorageTrieEntry, PackedStoredNibblesSubKey,
};
use reth_trie_db::{
    DatabaseHashedCursorFactory, DatabaseStorageRoot, DatabaseTrieCursorFactory, PackedKeyAdapter,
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

#[test]
fn next_dup_stops_at_newer_rows_and_resumes_across_slabs() -> eyre::Result<()> {
    let dir = TempDir::new()?;
    let bulk = BulkSlabWriter::new(dir.path())?;
    let account = B256::ZERO;
    bulk.write_sorted::<HashedStorages>((0..=10).step_by(2).map(|i| (account, entry(i))))?;
    bulk.write_sorted::<HashedStorages>([(account, entry(12)), (ACCOUNT, entry(14))])?;
    bulk.finish()?;
    let env = TempoDbEnv::open_with_config(
        dir.path(),
        TempoDbConfig::default()
            .with_o_direct(false)
            .with_l1_compaction_trigger(0),
    )?;
    let pinned = env.tx()?;
    let mut old = pinned.cursor_dup_read::<HashedStorages>()?;
    assert_eq!(old.seek_exact(account)?, Some((account, entry(0))));

    // The first rows still come from the base. The checkpoint shadows 4
    // and inserts 7, and the live memtable replaces 10.
    let writer = env.tx_mut()?;
    assert!(writer.delete::<HashedStorages>(account, Some(entry(4)))?);
    writer.put::<HashedStorages>(account, entry(7))?;
    writer.commit()?;
    env.checkpoint()?;
    let writer = env.tx_mut()?;
    let mut replacement = entry(10);
    replacement.value = U256::MAX;
    writer.put::<HashedStorages>(account, replacement)?;
    writer.commit()?;

    let latest = env.tx()?;
    let mut cursor = latest.cursor_dup_read::<HashedStorages>()?;
    assert_eq!(
        cursor.seek_by_key_subkey(account, entry(0).key)?,
        Some(entry(0))
    );
    for row in [
        entry(2),
        entry(6),
        entry(7),
        entry(8),
        replacement,
        entry(12),
    ] {
        assert_eq!(cursor.next_dup_val()?, Some(row));
    }
    assert_eq!(cursor.next_dup()?, None);
    assert_eq!(cursor.next_no_dup()?, Some((ACCOUNT, entry(14))));

    // Changing direction or switching to a whole-table walk must discard
    // the saved position in the slab.
    assert_eq!(cursor.seek_exact(account)?, Some((account, entry(0))));
    assert_eq!(cursor.next()?, Some((account, entry(2))));
    assert_eq!(cursor.next_dup_val()?, Some(entry(6)));
    assert_eq!(
        cursor.seek_by_key_subkey(account, entry(8).key)?,
        Some(entry(8))
    );
    assert_eq!(cursor.prev_dup()?, Some((account, entry(7))));
    assert_eq!(cursor.next_dup_val()?, Some(entry(8)));
    assert_eq!(cursor.next_dup_val()?, Some(replacement));

    env.compact()?;
    for n in (2..=12).step_by(2) {
        assert_eq!(old.next_dup_val()?, Some(entry(n)));
    }
    assert_eq!(old.next_dup()?, None);
    Ok(())
}

#[test]
fn packed_trie_node_updates_keep_the_same_sort_key() -> eyre::Result<()> {
    let dir = TempDir::new()?;
    let bulk = BulkSlabWriter::new(dir.path())?;
    let account = B256::ZERO;
    let mut original = node(1);
    original.nibbles = PackedStoredNibblesSubKey::from(Nibbles::from_nibbles([0, 0, 1]));
    let mut sibling = node(2);
    sibling.nibbles = PackedStoredNibblesSubKey::from(Nibbles::from_nibbles([0, 0, 1, 0]));
    bulk.write_sorted::<PackedStoragesTrie>([
        (account, original.clone()),
        (account, sibling.clone()),
    ])?;
    bulk.finish()?;
    let config = TempoDbConfig::default()
        .with_skip_trie_writes(false)
        .with_o_direct(false);
    let mut updated = original.clone();
    updated.node = node(81).node;
    {
        let env = TempoDbEnv::open_with_config(dir.path(), config.clone())?;
        let before = env.tx()?;
        let writer = env.tx_mut()?;
        writer.put::<PackedStoragesTrie>(account, updated.clone())?;
        assert!(!writer.delete::<PackedStoragesTrie>(account, Some(original.clone()))?);
        writer.commit()?;
        env.checkpoint()?;
        assert_eq!(before.get::<PackedStoragesTrie>(account)?, Some(original));
    }
    let env = TempoDbEnv::open_with_config(dir.path(), config)?;
    let reader = env.tx()?;
    let mut cursor = reader.cursor_dup_read::<PackedStoragesTrie>()?;
    assert_eq!(
        cursor.seek_by_key_subkey(account, updated.nibbles.clone())?,
        Some(updated)
    );
    assert_eq!(cursor.next_dup_val()?, Some(sibling));
    assert_eq!(cursor.next_dup_val()?, None);
    Ok(())
}

fn storage_proof(tx: &impl DbTx, targets: B256Set) -> eyre::Result<StorageMultiProof> {
    let proof = StorageProof::new_hashed(
        DatabaseTrieCursorFactory::<_, PackedKeyAdapter>::new(tx),
        DatabaseHashedCursorFactory::new(tx),
        ACCOUNT,
    );
    Ok(proof.storage_multiproof(targets)?)
}

#[test]
fn packed_storage_multiproof_matches_mdbx_for_present_and_absent_slots() -> eyre::Result<()> {
    let source = TempDir::new()?;
    let target = TempDir::new()?;
    let mut db = DatabaseEnv::open(
        source.path(),
        DatabaseEnvKind::RW,
        DatabaseArguments::new(ClientVersion::default()),
    )?;
    db.create_tables()?;
    let mut slots = Vec::new();
    for i in 0..ROWS {
        slots.push(StorageEntry {
            key: keccak256(i.to_be_bytes()),
            value: U256::from(i + 1),
        });
    }
    slots.sort_unstable_by_key(|slot| slot.key);
    let tx = db.tx_mut()?;
    for slot in &slots {
        tx.put::<HashedStorages>(ACCOUNT, *slot)?;
    }
    tx.commit()?;

    let (root, _, updates) =
        StorageRoot::<DatabaseTrieCursorFactory<_, PackedKeyAdapter>, _>::from_tx_hashed(
            &db.tx()?,
            ACCOUNT,
        )
        .root_with_updates()?;
    let mut nodes = updates
        .storage_nodes
        .into_iter()
        .map(|(path, node)| PackedStorageTrieEntry {
            nibbles: path.into(),
            node,
        })
        .collect::<Vec<_>>();
    nodes.sort_unstable_by(|a, b| a.nibbles.cmp(&b.nibbles));
    let tx = db.tx_mut()?;
    for node in &nodes {
        tx.put::<PackedStoragesTrie>(ACCOUNT, node.clone())?;
    }
    tx.commit()?;

    let bulk = BulkSlabWriter::new(target.path())?;
    for chunk in slots.chunks(1024) {
        bulk.write_sorted::<HashedStorages>(chunk.iter().map(|slot| (ACCOUNT, *slot)))?;
    }
    bulk.write_sorted::<PackedStoragesTrie>(nodes.into_iter().map(|node| (ACCOUNT, node)))?;
    bulk.finish()?;
    let env = TempoDbEnv::open_with_config(
        target.path(),
        TempoDbConfig::default()
            .with_o_direct(false)
            .with_skip_trie_writes(false),
    )?;
    let targets: B256Set = (ROWS - 128..ROWS + 128)
        .map(|i| keccak256(i.to_be_bytes()))
        .collect();
    let expected = storage_proof(&db.tx()?, targets.clone())?;
    assert_eq!(expected.root, root);
    assert_eq!(storage_proof(&env.tx()?, targets)?, expected);
    Ok(())
}
