//! Feature `R34-F23`: R37 Embedded Analytics & Executive Dashboards (`OWN-15`, `analytics/bi`).

pub mod r37_embedded_analytics_executive_dashboards_adapter;
pub mod r37_embedded_analytics_executive_dashboards_schema;
pub mod r37_embedded_analytics_executive_dashboards_service;

pub use r37_embedded_analytics_executive_dashboards_adapter::BiAnalyticsAdapter;
pub use r37_embedded_analytics_executive_dashboards_schema::{
    ENTITY_TABLE, EVENT_TYPE, EmbedTokenClaims, FEATURE_ID, MAX_EMBED_TOKEN_TTL_SECS,
    MIN_SIGNING_SECRET_LEN, RENDER_P95_SLA_MS, ROUTE_ALIAS, ROUTE_SHORT, ReportScheduleRequest,
    ReportScheduleResponse, ReportScheduleUpdateRequest,
};
pub use r37_embedded_analytics_executive_dashboards_service::{
    BiAnalyticsService, mint_signed_embed_token, verify_signed_embed_token,
};
