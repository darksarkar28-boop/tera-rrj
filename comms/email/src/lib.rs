//! Feature `R34-F26`: R25 Branded Email Edge & Inbound Reply Pipe (`OWN-18`, `comms/email`).

pub mod r25_branded_email_edge_inbound_reply_pipe_adapter;
pub mod r25_branded_email_edge_inbound_reply_pipe_schema;
pub mod r25_branded_email_edge_inbound_reply_pipe_service;

pub use r25_branded_email_edge_inbound_reply_pipe_adapter::CommsEmailAdapter;
pub use r25_branded_email_edge_inbound_reply_pipe_schema::{
    CommsEmailRequest, CommsEmailResponse, CommsEmailUpdateRequest, ENTITY_TABLE, EVENT_TYPE,
    FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, validate_request,
};
pub use r25_branded_email_edge_inbound_reply_pipe_service::{
    CommsEmailService, compute_dkim_blake3_digest,
};
