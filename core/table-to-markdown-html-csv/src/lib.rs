//! Feature `R34-F02`: Table-to-Markdown/HTML/CSV Parser (`tera-rrj-table-parser`).

pub mod table_to_markdown_html_csv_parser_adapter;
pub mod table_to_markdown_html_csv_parser_schema;
pub mod table_to_markdown_html_csv_parser_service;

pub use table_to_markdown_html_csv_parser_adapter::{
    DEFAULT_MAX_USAGE_UNITS_PER_TENANT, DEFAULT_RATE_CAPACITY, DEFAULT_RATE_REFILL_PER_SEC,
    TableParserAdapter,
};
pub use table_to_markdown_html_csv_parser_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_CELLS_HARD_LIMIT, ROUTE_ALIAS, ROUTE_SHORT,
    SCHEMA_VERSION, TableParseRequest, TableParseResponse, TableUpdateRequest, validate_table_grid,
};
pub use table_to_markdown_html_csv_parser_service::{
    TableParserService, render_csv, render_html, render_markdown,
};
