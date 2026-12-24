//! Feature `R34-F35`: Self-Optimizing Autonomous Domain Agent v2 (`Core-Unique`, `ai/autonomous-v2`).

pub mod local_document_plan;
pub mod self_optimizing_autonomous_domain_agent_v2_adapter;
pub mod self_optimizing_autonomous_domain_agent_v2_schema;
pub mod self_optimizing_autonomous_domain_agent_v2_service;

pub use self_optimizing_autonomous_domain_agent_v2_adapter::AutonomousAgentV2Adapter;
pub use self_optimizing_autonomous_domain_agent_v2_schema::{
    AutonomousAgentRequest, AutonomousAgentResponse, AutonomousAgentUpdateRequest, ENTITY_TABLE,
    EVENT_TYPE, FEATURE_ID, MAX_AGENT_STEPS, ROUTE_ALIAS, ROUTE_SHORT, STEP_SLA_MS,
};
pub use self_optimizing_autonomous_domain_agent_v2_service::{
    AutonomousAgentV2Service, compute_reward_optimization,
};
