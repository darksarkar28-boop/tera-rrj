use std::{
    sync::{Arc, Barrier},
    thread,
};

use serde::Deserialize;
use tera_rrj_crdt::yjs_room::{RoomKey, YjsRoomStore};
use tera_rrj_kernel::KernelError;
use yrs::{Doc, GetString, ReadTxn, StateVector, Text, Transact, Update, updates::decoder::Decode};

#[derive(Deserialize)]
struct JsFixture {
    initial: String,
    left: String,
    right: String,
    vector_after_edits: String,
    deletion: String,
    with_both: String,
    after_deletion: String,
}

fn fixture() -> JsFixture {
    serde_json::from_str(include_str!("../fixtures/yjs_v1.json")).unwrap()
}

fn text(update: &[u8]) -> String {
    let doc = Doc::new();
    let text = doc.get_or_insert_text("body");
    doc.transact_mut()
        .apply_update(Update::decode_v1(update).unwrap())
        .unwrap();
    text.get_string(&doc.transact())
}

#[test]
fn js_concurrent_inserts_and_delete_only_delta_converge_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let a = RoomKey::new("a", "pdf-1").unwrap();
    let b = RoomKey::new("b", "pdf-1").unwrap();
    let f = fixture();
    {
        let store = YjsRoomStore::open(dir.path()).unwrap();
        for (key, order) in [(&a, [&f.left, &f.right]), (&b, [&f.right, &f.left])] {
            assert_eq!(store.create(key).unwrap(), 1);
            let mut version = store
                .apply(key, 1, &hex::decode(&f.initial).unwrap())
                .unwrap();
            for op in order.into_iter().chain([&f.left]) {
                version = store
                    .apply(key, version, &hex::decode(op).unwrap())
                    .unwrap();
            }
            assert_eq!(text(&store.sync(key, None).unwrap().update_v1), f.with_both);
            store
                .apply(key, version, &hex::decode(&f.deletion).unwrap())
                .unwrap();
        }
    }
    let store = YjsRoomStore::open(dir.path()).unwrap();
    for key in [&a, &b] {
        let sync = store.sync(key, None).unwrap();
        assert_eq!(text(&sync.update_v1), f.after_deletion);
        assert_eq!(
            StateVector::decode_v1(&sync.state_vector_v1).unwrap(),
            StateVector::decode_v1(&hex::decode(&f.vector_after_edits).unwrap()).unwrap()
        );
        let delta = store
            .sync(key, Some(&hex::decode(&f.vector_after_edits).unwrap()))
            .unwrap();
        let peer = Doc::new();
        let body = peer.get_or_insert_text("body");
        for raw in [&f.initial, &f.left, &f.right] {
            peer.transact_mut()
                .apply_update(Update::decode_v1(&hex::decode(raw).unwrap()).unwrap())
                .unwrap();
        }
        peer.transact_mut()
            .apply_update(Update::decode_v1(&delta.update_v1).unwrap())
            .unwrap();
        assert_eq!(body.get_string(&peer.transact()), f.after_deletion);
    }
}

#[test]
fn causally_early_update_survives_wal_restart_until_its_parent_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let key = RoomKey::new("a", "ordered").unwrap();
    let client = Doc::new();
    let body = client.get_or_insert_text("body");
    body.insert(&mut client.transact_mut(), 0, "first");
    let first = client.transact().encode_diff_v1(&StateVector::default());
    let vector = client.transact().state_vector();
    body.insert(&mut client.transact_mut(), 5, " second");
    let second = client.transact().encode_diff_v1(&vector);
    {
        let store = YjsRoomStore::open(dir.path()).unwrap();
        store.create(&key).unwrap();
        assert_eq!(store.apply(&key, 1, &second).unwrap(), 2);
    }
    let reopened = YjsRoomStore::open(dir.path()).unwrap();
    reopened.apply(&key, 2, &first).unwrap();
    assert_eq!(
        text(&reopened.sync(&key, None).unwrap().update_v1),
        "first second"
    );
}

#[test]
fn one_version_wins_concurrently_and_the_other_can_be_reapplied() {
    let dir = tempfile::tempdir().unwrap();
    let key = RoomKey::new("tenant", "doc").unwrap();
    let store = Arc::new(YjsRoomStore::open(dir.path()).unwrap());
    let f = fixture();
    store.create(&key).unwrap();
    store
        .apply(&key, 1, &hex::decode(f.initial).unwrap())
        .unwrap();
    let gate = Arc::new(Barrier::new(2));
    let updates = [hex::decode(f.left).unwrap(), hex::decode(f.right).unwrap()];
    let results = thread::scope(|scope| {
        let workers = updates.each_ref().map(|bytes| {
            let store = &store;
            let key = &key;
            let gate = &gate;
            scope.spawn(move || {
                gate.wait();
                store.apply(key, 2, bytes)
            })
        });
        workers.map(|w| w.join().unwrap())
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let loser = results
        .iter()
        .position(|r| matches!(r, Err(KernelError::VersionConflict { .. })))
        .unwrap();
    store.apply(&key, 3, &updates[loser]).unwrap();
    assert_eq!(
        text(&store.sync(&key, None).unwrap().update_v1),
        f.with_both
    );
}

#[test]
fn room_tenant_mismatch_malformed_input_and_tombstones_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let store = YjsRoomStore::open(dir.path()).unwrap();
    let a = RoomKey::new("a", "doc").unwrap();
    let b = RoomKey::new("b", "doc").unwrap();
    assert!(RoomKey::new("a\n", "doc").is_err());
    store.create(&a).unwrap();
    assert!(matches!(
        store.sync(&b, None),
        Err(KernelError::NotFound(_))
    ));
    assert!(matches!(
        store.apply(&b, 1, &[0, 0]),
        Err(KernelError::NotFound(_))
    ));
    assert!(matches!(
        store.apply(&a, 1, &[255]),
        Err(KernelError::Validation(_))
    ));
    assert!(matches!(
        store.apply(&a, 1, &vec![0; 256 * 1024 + 1]),
        Err(KernelError::Validation(_))
    ));
    assert!(matches!(
        store.sync(&a, Some(&[255])),
        Err(KernelError::Validation(_))
    ));
    assert_eq!(store.sync(&a, None).unwrap().version, 1);
    store.delete(&a).unwrap();
    drop(store);
    let reopened = YjsRoomStore::open(dir.path()).unwrap();
    assert!(reopened.create(&a).is_err());
    assert!(matches!(
        reopened.sync(&a, None),
        Err(KernelError::NotFound(_))
    ));
}
