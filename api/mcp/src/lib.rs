//! R34-F12: Typed MCP Server & Tool-Schema Contract (`OWN-02`).

pub mod typed_mcp_server_tool_schema_contract_adapter;
pub mod typed_mcp_server_tool_schema_contract_schema;
pub mod typed_mcp_server_tool_schema_contract_service;

pub use typed_mcp_server_tool_schema_contract_adapter::McpAdapter;
pub use typed_mcp_server_tool_schema_contract_schema::{
    ALLOWED_CAPABILITY_SCOPES, ALLOWED_TOOLS, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, McpRequest,
    McpResponse, McpUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2,
    VALID_APPROVAL_STATES, default_mcp_dag, validate_approval_state,
};
pub use typed_mcp_server_tool_schema_contract_service::McpService;
