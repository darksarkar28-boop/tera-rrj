//! R34-F13: R03 CloudEvents & Durable Workflow Bridge (`OWN-02`).

pub mod r03_cloudevents_durable_workflow_bridge_adapter;
pub mod r03_cloudevents_durable_workflow_bridge_schema;
pub mod r03_cloudevents_durable_workflow_bridge_service;

pub use r03_cloudevents_durable_workflow_bridge_adapter::CloudEventsBridgeAdapter;
pub use r03_cloudevents_durable_workflow_bridge_schema::{
    DEFAULT_MAX_RETRIES, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_ALLOWED_RETRIES, ROUTE_ALIAS,
    ROUTE_SHORT, SCHEMA_VERSION_V2, WorkflowBridgeRequest, WorkflowBridgeResponse,
    WorkflowBridgeUpdateRequest, default_workflow_bridge_dag, validate_target_endpoint,
};
pub use r03_cloudevents_durable_workflow_bridge_service::{
    CloudEventsBridgeService, compute_backoff_ms,
};
