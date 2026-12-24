//! Feature `R34-F22`: R11 CRDT Multiplayer Co-Editing & Presence (`collab/crdt`).

pub mod r11_crdt_multiplayer_co_editing_presence_adapter;
pub mod r11_crdt_multiplayer_co_editing_presence_schema;
pub mod r11_crdt_multiplayer_co_editing_presence_service;

pub use r11_crdt_multiplayer_co_editing_presence_adapter::CrdtCollabAdapter;
pub use r11_crdt_multiplayer_co_editing_presence_schema::{
    CrdtSnapshotRequest, CrdtSnapshotResponse, CrdtSnapshotUpdateRequest, ENTITY_TABLE, EVENT_TYPE,
    FEATURE_ID, MAX_CONCURRENT_EDITORS, MAX_CONTENT_BYTES, PRESENCE_SLA_MIN_EDITORS,
    PRESENCE_SLA_P95_MS, PresenceCursor, ROUTE_ALIAS, ROUTE_SHORT, validate_presence_cursors,
    validate_request, validate_state_vector, validate_update_request,
};
pub use r11_crdt_multiplayer_co_editing_presence_service::{
    CrdtCollabService, compute_snapshot_digest, merge_state_vectors,
};

pub mod yjs_room;
