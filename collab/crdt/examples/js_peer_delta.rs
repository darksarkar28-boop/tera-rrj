use tera_rrj_crdt::yjs_room::{RoomKey, YjsRoomStore};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let doc: serde_json::Value = serde_json::from_str(include_str!("../fixtures/yjs_v1.json"))?;
    let fixture_bytes =
        |key: &str| hex::decode(doc[key].as_str().expect("committed fixture missing key"));
    let dir = tempfile::tempdir()?;
    let store = YjsRoomStore::open(dir.path())?;
    let room = RoomKey::new("example-tenant", "example-document")?;
    let mut version = store.create(&room)?;
    for key in ["initial", "left", "right", "deletion"] {
        version = store.apply(&room, version, &fixture_bytes(key)?)?;
    }
    let sync = store.sync(&room, Some(&fixture_bytes("vector_after_edits")?))?;
    println!("{}", hex::encode(sync.update_v1));
    Ok(())
}
