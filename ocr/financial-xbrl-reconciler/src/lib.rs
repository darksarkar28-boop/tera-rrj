//! Feature `R34-F76`: Multi-Page Financial Statement & XBRL Reconciler
//! (`ocr/financial-xbrl-reconciler`).
//!
//! Extracts multi-page Balance Sheet (`balance_sheet`), Income Statement (`income_statement`),
//! and Cash Flow (`cash_flow`) financial tables, maps line items using configurable GAAP/IFRS
//! rule maps (`us_gaap`, `ifrs`, `custom_gaap`), links R38 footnote references, and performs
//! deterministic balance-sheet accounting reconciliation
//! (`total_assets_cents == total_liabilities_cents + total_equity_cents` within `tolerance_cents`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    blake3_hex, compile_bounded_dag, now_ms, verify_audit_chain,
};

pub const FEATURE_ID: &str = "R34-F76";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/financial-xbrl-reconciler";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/multi-page-financial-statement-xbrl-reconciler";
pub const EVENT_TYPE: &str = "com.signet.r34.multi_page_financial_statement_xbrl_reconciler.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_financial_xbrl_reconciler_f76";

pub const ALLOWED_STATEMENT_TYPES: &[&str] = &["balance_sheet", "income_statement", "cash_flow"];
pub const ALLOWED_ACCOUNTING_STANDARDS: &[&str] = &["us_gaap", "ifrs", "custom_gaap"];
pub const DEFAULT_MAX_USAGE_UNITS_PER_TENANT: u64 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinancialLineItem {
    pub label: String,
    pub amount_cents: i64,
    pub page_number: u32,
    #[serde(default)]
    pub section: Option<String>,
    #[serde(default)]
    pub footnote_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MappedLineItem {
    pub label: String,
    pub amount_cents: i64,
    pub page_number: u32,
    pub section: Option<String>,
    pub xbrl_tag: String,
    pub footnote_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinancialStatementInput {
    pub statement_type: String,
    #[serde(default)]
    pub line_items: Vec<FinancialLineItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialXbrlReconcilerRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub accounting_standard: String,
    #[serde(default)]
    pub statements: Vec<FinancialStatementInput>,
    #[serde(default)]
    pub total_assets_cents: i64,
    #[serde(default)]
    pub total_liabilities_cents: i64,
    #[serde(default)]
    pub total_equity_cents: i64,
    #[serde(default)]
    pub tolerance_cents: i64,
    #[serde(default)]
    pub custom_rule_map: BTreeMap<String, String>,
    #[serde(default)]
    pub footnote_refs: Vec<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialXbrlReconcilerUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub accounting_standard: Option<String>,
    #[serde(default)]
    pub statements: Option<Vec<FinancialStatementInput>>,
    #[serde(default)]
    pub total_assets_cents: Option<i64>,
    #[serde(default)]
    pub total_liabilities_cents: Option<i64>,
    #[serde(default)]
    pub total_equity_cents: Option<i64>,
    #[serde(default)]
    pub tolerance_cents: Option<i64>,
    #[serde(default)]
    pub custom_rule_map: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub footnote_refs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialXbrlReconcilerResponse {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub accounting_standard: String,
    pub statements: Vec<FinancialStatementInput>,
    pub mapped_items: Vec<MappedLineItem>,
    pub xbrl_taxonomy_tags: Vec<String>,
    pub custom_rule_map: BTreeMap<String, String>,
    pub footnote_refs: Vec<String>,
    pub total_assets_cents: i64,
    pub total_liabilities_cents: i64,
    pub total_equity_cents: i64,
    pub tolerance_cents: i64,
    pub variance_cents: i64,
    pub accounting_balanced: bool,
    pub provenance_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_chain: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn validate_accounting_standard(standard: &str) -> Result<String, KernelError> {
    let lower = standard.trim().to_ascii_lowercase();
    if !ALLOWED_ACCOUNTING_STANDARDS.contains(&lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported accounting_standard: {standard}"
        )));
    }
    Ok(lower)
}

fn validate_statement_type(statement_type: &str) -> Result<String, KernelError> {
    let lower = statement_type.trim().to_ascii_lowercase();
    if !ALLOWED_STATEMENT_TYPES.contains(&lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported statement_type: {statement_type}"
        )));
    }
    Ok(lower)
}

fn validate_statements(
    statements: &[FinancialStatementInput],
) -> Result<Vec<FinancialStatementInput>, KernelError> {
    if statements.is_empty() {
        return Err(KernelError::Validation(
            "statements must contain at least one financial statement".into(),
        ));
    }
    let mut normalized = Vec::with_capacity(statements.len());
    for stmt in statements {
        let statement_type = validate_statement_type(&stmt.statement_type)?;
        for item in &stmt.line_items {
            if item.label.trim().is_empty() {
                return Err(KernelError::Validation(
                    "financial line item label must be non-empty".into(),
                ));
            }
            if item.page_number == 0 {
                return Err(KernelError::Validation(
                    "financial line item page_number must be >= 1".into(),
                ));
            }
        }
        normalized.push(FinancialStatementInput {
            statement_type,
            line_items: stmt.line_items.clone(),
        });
    }
    Ok(normalized)
}

fn validate_tolerance(tolerance_cents: i64) -> Result<(), KernelError> {
    if tolerance_cents < 0 {
        return Err(KernelError::Validation(
            "tolerance_cents must be non-negative".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(req: &FinancialXbrlReconcilerRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation(
            "document_id must be non-empty".into(),
        ));
    }
    validate_accounting_standard(&req.accounting_standard)?;
    validate_tolerance(req.tolerance_cents)?;
    validate_statements(&req.statements)?;
    Ok(())
}

fn normalize_label_key(label: &str) -> String {
    label
        .trim()
        .to_ascii_lowercase()
        .replace([' ', '-', '/'], "_")
}

fn default_xbrl_tag(standard: &str, statement_type: &str, label: &str) -> String {
    let key = normalize_label_key(label);
    match standard {
        "ifrs" => match key.as_str() {
            "cash" | "cash_and_cash_equivalents" => "ifrs-full:CashAndCashEquivalents".to_string(),
            "accounts_receivable" | "trade_receivables" => {
                "ifrs-full:TradeAndOtherCurrentReceivables".to_string()
            }
            "total_assets" => "ifrs-full:Assets".to_string(),
            "accounts_payable" | "trade_payables" => {
                "ifrs-full:TradeAndOtherCurrentPayables".to_string()
            }
            "total_liabilities" => "ifrs-full:Liabilities".to_string(),
            "total_equity" | "stockholders_equity" => "ifrs-full:Equity".to_string(),
            "revenue" | "total_revenue" => "ifrs-full:Revenue".to_string(),
            "net_income" | "profit_loss" => "ifrs-full:ProfitLoss".to_string(),
            "operating_cash_flow" => "ifrs-full:CashFlowsFromUsedInOperatingActivities".to_string(),
            _ => format!("ifrs-full:{statement_type}_{key}"),
        },
        "custom_gaap" => format!("custom:{statement_type}_{key}"),
        _ => match key.as_str() {
            "cash" | "cash_and_cash_equivalents" => {
                "us-gaap:CashAndCashEquivalentsAtCarryingValue".to_string()
            }
            "accounts_receivable" | "trade_receivables" => {
                "us-gaap:AccountsReceivableNetCurrent".to_string()
            }
            "total_assets" => "us-gaap:Assets".to_string(),
            "accounts_payable" | "trade_payables" => "us-gaap:AccountsPayableCurrent".to_string(),
            "total_liabilities" => "us-gaap:Liabilities".to_string(),
            "total_equity" | "stockholders_equity" => "us-gaap:StockholdersEquity".to_string(),
            "revenue" | "total_revenue" => "us-gaap:Revenues".to_string(),
            "net_income" | "profit_loss" => "us-gaap:NetIncomeLoss".to_string(),
            "operating_cash_flow" => {
                "us-gaap:NetCashProvidedByUsedInOperatingActivities".to_string()
            }
            _ => format!("us-gaap:{statement_type}_{key}"),
        },
    }
}

fn map_line_items(
    standard: &str,
    statements: &[FinancialStatementInput],
    custom_rule_map: &BTreeMap<String, String>,
    doc_footnotes: &[String],
) -> (Vec<MappedLineItem>, Vec<String>, Vec<String>) {
    let mut normalized_rules = BTreeMap::new();
    for (k, v) in custom_rule_map {
        if !v.trim().is_empty() {
            normalized_rules.insert(normalize_label_key(k), v.trim().to_string());
        }
    }

    let mut mapped_items = Vec::new();
    let mut tag_set = BTreeSet::new();
    let mut footnote_set: BTreeSet<String> = doc_footnotes
        .iter()
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty())
        .collect();

    for stmt in statements {
        for item in &stmt.line_items {
            let key = normalize_label_key(&item.label);
            let xbrl_tag = normalized_rules
                .get(&key)
                .cloned()
                .unwrap_or_else(|| default_xbrl_tag(standard, &stmt.statement_type, &item.label));
            let item_footnotes: Vec<String> = item
                .footnote_refs
                .iter()
                .map(|f| f.trim().to_string())
                .filter(|f| !f.is_empty())
                .collect();
            for f in &item_footnotes {
                footnote_set.insert(f.clone());
            }
            tag_set.insert(xbrl_tag.clone());
            mapped_items.push(MappedLineItem {
                label: item.label.clone(),
                amount_cents: item.amount_cents,
                page_number: item.page_number,
                section: item.section.clone(),
                xbrl_tag,
                footnote_refs: item_footnotes,
            });
        }
    }

    (
        mapped_items,
        tag_set.into_iter().collect(),
        footnote_set.into_iter().collect(),
    )
}

fn reconcile_balance_sheet(
    total_assets_cents: i64,
    total_liabilities_cents: i64,
    total_equity_cents: i64,
    tolerance_cents: i64,
) -> (i64, bool) {
    let liab_plus_eq = i128::from(total_liabilities_cents) + i128::from(total_equity_cents);
    let diff = i128::from(total_assets_cents) - liab_plus_eq;
    let balanced = diff.abs() <= i128::from(tolerance_cents);
    let variance_cents = diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    (variance_cents, balanced)
}

/// Computes deterministic BLAKE3 provenance digest for XBRL reconciliation output.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_provenance_blake3(
    document_id: &str,
    accounting_standard: &str,
    total_assets_cents: i64,
    total_liabilities_cents: i64,
    total_equity_cents: i64,
    variance_cents: i64,
    accounting_balanced: bool,
    xbrl_taxonomy_tags: &[String],
    footnote_refs: &[String],
) -> String {
    let mut tags = xbrl_taxonomy_tags.to_vec();
    tags.sort();
    let mut footnotes = footnote_refs.to_vec();
    footnotes.sort();
    let canonical = format!(
        "{FEATURE_ID}|{document_id}|{accounting_standard}|{total_assets_cents}|{total_liabilities_cents}|{total_equity_cents}|{variance_cents}|{accounting_balanced}|{}|{}",
        tags.join(","),
        footnotes.join(",")
    );
    blake3_hex(canonical.as_bytes())
}

fn evaluate_status(degraded: bool, accounting_balanced: bool) -> String {
    if degraded {
        "degraded_reconciliation_queued".to_string()
    } else if accounting_balanced {
        "reconciled_balanced".to_string()
    } else {
        "variance_flagged".to_string()
    }
}

fn append_transition(
    chain: &mut Vec<AuditTransition>,
    from_status: &str,
    to_status: &str,
    reason: &str,
    timestamp_ms: u64,
) -> String {
    let sequence = (chain.len() as u32) + 1;
    let prev_checksum = chain
        .last()
        .map(|t| t.audit_checksum.clone())
        .unwrap_or_default();
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    chain.push(AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum,
        audit_checksum: audit_checksum.clone(),
    });
    audit_checksum
}

fn count_wal_lines(path: &Path) -> usize {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .count()
}

pub struct FinancialXbrlReconcilerService {
    repo: WalEntityRepository,
    ledger: WalUsageLedger,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    usage_entries: RwLock<usize>,
}

impl FinancialXbrlReconcilerService {
    pub fn new(
        wal_root: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let root = wal_root.as_ref();
        let repo_path = root.join(format!("{ENTITY_TABLE}.wal"));
        let ledger_path = root.join(format!("{ENTITY_TABLE}_usage.wal"));
        let repo = WalEntityRepository::open(repo_path)?;
        let ledger = WalUsageLedger::open(&ledger_path, DEFAULT_MAX_USAGE_UNITS_PER_TENANT)?;
        let initial_count = count_wal_lines(&ledger_path);
        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            usage_entries: RwLock::new(initial_count),
        })
    }

    pub fn execute(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        req: FinancialXbrlReconcilerRequest,
    ) -> Result<(FinancialXbrlReconcilerResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "statement_extraction".to_string(),
                "taxonomy_mapping".to_string(),
                "footnote_linking".to_string(),
                "balance_sheet_reconciliation".to_string(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "xbrl-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let accounting_standard = validate_accounting_standard(&req.accounting_standard)?;
        let statements = validate_statements(&req.statements)?;
        let (mapped_items, xbrl_taxonomy_tags, footnote_refs) = map_line_items(
            &accounting_standard,
            &statements,
            &req.custom_rule_map,
            &req.footnote_refs,
        );
        let (variance_cents, accounting_balanced) = reconcile_balance_sheet(
            req.total_assets_cents,
            req.total_liabilities_cents,
            req.total_equity_cents,
            req.tolerance_cents,
        );
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = evaluate_status(degraded, accounting_balanced);

        let provenance_blake3 = compute_provenance_blake3(
            &req.document_id,
            &accounting_standard,
            req.total_assets_cents,
            req.total_liabilities_cents,
            req.total_equity_cents,
            variance_cents,
            accounting_balanced,
            &xbrl_taxonomy_tags,
            &footnote_refs,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("STATEMENTS_EXTRACTED", "XBRL_MAPPED", actor_id);
        chain.push("XBRL_MAPPED", &status, &provenance_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = FinancialXbrlReconcilerResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            accounting_standard,
            statements,
            mapped_items,
            xbrl_taxonomy_tags,
            custom_rule_map: req.custom_rule_map,
            footnote_refs,
            total_assets_cents: req.total_assets_cents,
            total_liabilities_cents: req.total_liabilities_cents,
            total_equity_cents: req.total_equity_cents,
            tolerance_cents: req.tolerance_cents,
            variance_cents,
            accounting_balanced,
            provenance_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            audit_chain: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status,
            payload_json,
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
            let mut count = self
                .usage_entries
                .write()
                .expect("usage_entries lock poisoned");
            *count += 1;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "reconcile_financial_xbrl".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: FinancialXbrlReconcilerResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FinancialXbrlReconcilerResponse, KernelError> {
        let record = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("financial xbrl reconciliation {id} not found"))
        })?;
        let mut out: FinancialXbrlReconcilerResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<FinancialXbrlReconcilerResponse>, KernelError> {
        let mut results = Vec::new();
        for rec in self.repo.list_for_tenant(tenant_id) {
            let mut out: FinancialXbrlReconcilerResponse = serde_json::from_str(&rec.payload_json)?;
            out.version = rec.version;
            out.status = rec.status;
            out.audit_checksum = rec.audit_checksum;
            out.updated_at_ms = rec.updated_at_ms;
            results.push(out);
        }
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: FinancialXbrlReconcilerUpdateRequest,
    ) -> Result<FinancialXbrlReconcilerResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();

        if let Some(std_name) = req.accounting_standard {
            current.accounting_standard = validate_accounting_standard(&std_name)?;
        }
        if let Some(stmts) = req.statements {
            current.statements = validate_statements(&stmts)?;
        }
        if let Some(assets) = req.total_assets_cents {
            current.total_assets_cents = assets;
        }
        if let Some(liabs) = req.total_liabilities_cents {
            current.total_liabilities_cents = liabs;
        }
        if let Some(equity) = req.total_equity_cents {
            current.total_equity_cents = equity;
        }
        if let Some(tol) = req.tolerance_cents {
            validate_tolerance(tol)?;
            current.tolerance_cents = tol;
        }
        if let Some(rule_map) = req.custom_rule_map {
            current.custom_rule_map = rule_map;
        }
        if let Some(footnotes) = req.footnote_refs {
            current.footnote_refs = footnotes;
        }

        let (mapped_items, xbrl_taxonomy_tags, footnote_refs) = map_line_items(
            &current.accounting_standard,
            &current.statements,
            &current.custom_rule_map,
            &current.footnote_refs,
        );
        let (variance_cents, accounting_balanced) = reconcile_balance_sheet(
            current.total_assets_cents,
            current.total_liabilities_cents,
            current.total_equity_cents,
            current.tolerance_cents,
        );
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        current.mapped_items = mapped_items;
        current.xbrl_taxonomy_tags = xbrl_taxonomy_tags;
        current.footnote_refs = footnote_refs;
        current.variance_cents = variance_cents;
        current.accounting_balanced = accounting_balanced;
        current.degraded_mode = degraded;
        current.actor_id = actor_id.to_string();
        current.status = evaluate_status(degraded, accounting_balanced);
        current.provenance_blake3 = compute_provenance_blake3(
            &current.document_id,
            &current.accounting_standard,
            current.total_assets_cents,
            current.total_liabilities_cents,
            current.total_equity_cents,
            current.variance_cents,
            current.accounting_balanced,
            &current.xbrl_taxonomy_tags,
            &current.footnote_refs,
        );

        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            &current.status,
            &format!("{actor_id}:{}", &current.provenance_blake3[..16]),
            ts,
        );
        current.audit_checksum = new_checksum;
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.updated_at_ms = ts;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            current.audit_checksum.clone(),
        )?;
        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<FinancialXbrlReconcilerResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();
        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            "deleted",
            &format!("soft_delete:{actor_id}"),
            ts,
        );
        current.audit_checksum = new_checksum;
        current.status = "deleted".to_string();
        current.updated_at_ms = ts;

        let deleted = self.repo.soft_delete(tenant_id, id)?;
        current.version = deleted.version;
        current.updated_at_ms = deleted.updated_at_ms;
        Ok(current)
    }

    pub fn stream_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        let events = resp
            .audit_chain
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &t.audit_checksum,
                    resp.degraded_mode,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "document_id": resp.document_id,
                        "accounting_standard": resp.accounting_standard,
                        "accounting_balanced": resp.accounting_balanced,
                        "variance_cents": resp.variance_cents,
                        "xbrl_taxonomy_tags": resp.xbrl_taxonomy_tags,
                        "footnote_refs": resp.footnote_refs,
                        "provenance_blake3": resp.provenance_blake3,
                    }),
                )
            })
            .collect();
        Ok(events)
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        self.repo.list_for_tenant(tenant_id).into_iter().all(|rec| {
            let Ok(resp) =
                serde_json::from_str::<FinancialXbrlReconcilerResponse>(&rec.payload_json)
            else {
                return false;
            };
            verify_audit_chain(&resp.audit_chain)
                && resp
                    .audit_chain
                    .last()
                    .is_some_and(|t| t.audit_checksum == resp.audit_checksum)
        })
    }

    #[must_use]
    pub fn usage_ledger_len(&self) -> usize {
        self.usage_entries.read().map(|g| *g).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        FinancialXbrlReconcilerService,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = FinancialXbrlReconcilerService::new(dir.path(), Arc::clone(&resilience), otel)
            .expect("create service");
        (dir, svc, resilience)
    }

    fn sample_req() -> FinancialXbrlReconcilerRequest {
        FinancialXbrlReconcilerRequest {
            id: None,
            document_id: "doc-10k-fy25".into(),
            accounting_standard: "us_gaap".into(),
            statements: vec![
                FinancialStatementInput {
                    statement_type: "balance_sheet".into(),
                    line_items: vec![
                        FinancialLineItem {
                            label: "Cash and Cash Equivalents".into(),
                            amount_cents: 500_000,
                            page_number: 1,
                            section: Some("assets".into()),
                            footnote_refs: vec!["R38-FN-01".into()],
                        },
                        FinancialLineItem {
                            label: "Total Assets".into(),
                            amount_cents: 1_000_000,
                            page_number: 1,
                            section: Some("assets".into()),
                            footnote_refs: vec![],
                        },
                        FinancialLineItem {
                            label: "Total Liabilities".into(),
                            amount_cents: 400_000,
                            page_number: 2,
                            section: Some("liabilities".into()),
                            footnote_refs: vec!["R38-FN-03".into()],
                        },
                        FinancialLineItem {
                            label: "Total Equity".into(),
                            amount_cents: 600_000,
                            page_number: 2,
                            section: Some("equity".into()),
                            footnote_refs: vec![],
                        },
                    ],
                },
                FinancialStatementInput {
                    statement_type: "income_statement".into(),
                    line_items: vec![FinancialLineItem {
                        label: "Total Revenue".into(),
                        amount_cents: 2_500_000,
                        page_number: 3,
                        section: Some("revenue".into()),
                        footnote_refs: vec![],
                    }],
                },
                FinancialStatementInput {
                    statement_type: "cash_flow".into(),
                    line_items: vec![FinancialLineItem {
                        label: "Operating Cash Flow".into(),
                        amount_cents: 750_000,
                        page_number: 4,
                        section: Some("operating".into()),
                        footnote_refs: vec![],
                    }],
                },
            ],
            total_assets_cents: 1_000_000,
            total_liabilities_cents: 400_000,
            total_equity_cents: 600_000,
            tolerance_cents: 0,
            custom_rule_map: BTreeMap::new(),
            footnote_refs: vec!["R38-FN-00".into()],
            dag: None,
            correlation_id: Some("corr-f76".into()),
        }
    }

    #[test]
    fn reconciles_balanced_balance_sheet_with_footnotes_and_tags() {
        let (_dir, svc, _) = make_service();
        let (resp, replayed) = svc
            .execute("t1", "actor-1", "idem-1", sample_req())
            .unwrap();
        assert!(!replayed);
        assert!(resp.accounting_balanced);
        assert_eq!(resp.variance_cents, 0);
        assert_eq!(resp.status, "reconciled_balanced");
        assert_eq!(resp.provenance_blake3.len(), 64);
        assert!(
            resp.xbrl_taxonomy_tags
                .contains(&"us-gaap:Assets".to_string())
        );
        assert!(
            resp.xbrl_taxonomy_tags
                .contains(&"us-gaap:Revenues".to_string())
        );
        assert!(
            resp.xbrl_taxonomy_tags
                .contains(&"us-gaap:NetCashProvidedByUsedInOperatingActivities".to_string())
        );
        assert_eq!(
            resp.footnote_refs,
            vec!["R38-FN-00", "R38-FN-01", "R38-FN-03"]
        );
        assert!(svc.audit_chain_valid("t1"));
        assert_eq!(svc.usage_ledger_len(), 1);

        let events = svc.stream_events("t1", &resp.id).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, EVENT_TYPE);
    }

    #[test]
    fn flags_imbalanced_variance_and_respects_tolerance() {
        let (_dir, svc, _) = make_service();

        let mut imbalanced = sample_req();
        imbalanced.total_assets_cents = 1_000_250;
        imbalanced.tolerance_cents = 100;
        let (resp, _) = svc
            .execute("t1", "actor-1", "idem-imb", imbalanced)
            .unwrap();
        assert!(!resp.accounting_balanced);
        assert_eq!(resp.variance_cents, 250);
        assert_eq!(resp.status, "variance_flagged");

        let mut within_tol = sample_req();
        within_tol.total_assets_cents = 1_000_050;
        within_tol.tolerance_cents = 100;
        let (resp_ok, _) = svc
            .execute("t1", "actor-1", "idem-tol", within_tol)
            .unwrap();
        assert!(resp_ok.accounting_balanced);
        assert_eq!(resp_ok.variance_cents, 50);
        assert_eq!(resp_ok.status, "reconciled_balanced");
    }

    #[test]
    fn supports_ifrs_and_custom_gaap_rule_mapping() {
        let (_dir, svc, _) = make_service();

        let mut ifrs_req = sample_req();
        ifrs_req.accounting_standard = "ifrs".into();
        let (ifrs_resp, _) = svc.execute("t1", "actor-1", "idem-ifrs", ifrs_req).unwrap();
        assert!(
            ifrs_resp
                .xbrl_taxonomy_tags
                .contains(&"ifrs-full:Assets".to_string())
        );
        assert!(
            ifrs_resp
                .xbrl_taxonomy_tags
                .contains(&"ifrs-full:Equity".to_string())
        );

        let mut custom_req = sample_req();
        custom_req.accounting_standard = "custom_gaap".into();
        custom_req
            .custom_rule_map
            .insert("Total Assets".into(), "acme-gaap:ConsolidatedAssets".into());
        let (custom_resp, _) = svc
            .execute("t1", "actor-1", "idem-custom", custom_req)
            .unwrap();
        assert!(
            custom_resp
                .xbrl_taxonomy_tags
                .contains(&"acme-gaap:ConsolidatedAssets".to_string())
        );
    }

    #[test]
    fn rejects_empty_statements_negative_tolerance_and_invalid_standard() {
        let (_dir, svc, _) = make_service();

        let mut empty = sample_req();
        empty.statements.clear();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-empty", empty)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut neg_tol = sample_req();
        neg_tol.tolerance_cents = -1;
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-neg", neg_tol)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_std = sample_req();
        bad_std.accounting_standard = "unknown_gaap".into();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-std", bad_std)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (_dir, svc, _) = make_service();
        let (r1, rep1) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        let (r2, rep2) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(svc.usage_ledger_len(), 1);

        let mut modified = sample_req();
        modified.accounting_standard = "ifrs".into();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-dup", modified)
                .unwrap_err()
                .status_code(),
            409
        );
    }

    #[test]
    fn optimistic_locking_conflict_and_valid_update() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("t1", "actor-1", "idem-u", sample_req())
            .unwrap();

        let updated = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                FinancialXbrlReconcilerUpdateRequest {
                    expected_version: 1,
                    accounting_standard: Some("ifrs".into()),
                    statements: None,
                    total_assets_cents: Some(1_000_500),
                    total_liabilities_cents: None,
                    total_equity_cents: None,
                    tolerance_cents: Some(0),
                    custom_rule_map: None,
                    footnote_refs: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.accounting_standard, "ifrs");
        assert!(!updated.accounting_balanced);
        assert_eq!(updated.variance_cents, 500);
        assert_eq!(updated.status, "variance_flagged");
        assert_eq!(updated.audit_chain.len(), 3);
        assert!(svc.audit_chain_valid("t1"));

        let err = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                FinancialXbrlReconcilerUpdateRequest {
                    expected_version: 1,
                    accounting_standard: Some("us_gaap".into()),
                    statements: None,
                    total_assets_cents: None,
                    total_liabilities_cents: None,
                    total_equity_cents: None,
                    tolerance_cents: None,
                    custom_rule_map: None,
                    footnote_refs: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn soft_delete_is_non_resurrecting_and_returns_404() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("t1", "actor-1", "idem-del", sample_req())
            .unwrap();
        let deleted = svc.delete("t1", "actor-admin", &created.id).unwrap();
        assert_eq!(deleted.status, "deleted");
        assert_eq!(deleted.version, 2);

        assert_eq!(svc.get("t1", &created.id).unwrap_err().status_code(), 404);
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-del", sample_req())
                .unwrap_err()
                .status_code(),
            404
        );
        assert_eq!(svc.usage_ledger_len(), 1);
    }

    #[test]
    fn enforces_cross_tenant_isolation() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("tenant-a", "actor-a", "idem-ta", sample_req())
            .unwrap();
        assert_eq!(
            svc.get("tenant-b", &created.id).unwrap_err().status_code(),
            404
        );
        assert!(svc.list("tenant-b").unwrap().is_empty());
        assert_eq!(svc.list("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn rejects_cyclic_kahn_dag() {
        let (_dir, svc, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "extract".into(),
                    stage: "extract".into(),
                },
                DagNode {
                    id: "reconcile".into(),
                    stage: "reconcile".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "extract".into(),
                    to: "reconcile".into(),
                },
                DagEdge {
                    from: "reconcile".into(),
                    to: "extract".into(),
                },
            ],
        });
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-cyc", req)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn degraded_mode_and_wal_reload_across_restart() {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        resilience.set_tenant_degraded("t-deg", true);

        let (deg_id, norm_id) = {
            let svc = FinancialXbrlReconcilerService::new(
                dir.path(),
                Arc::clone(&resilience),
                Arc::clone(&otel),
            )
            .expect("open 1");
            let (deg, _) = svc
                .execute("t-deg", "actor-d", "idem-deg", sample_req())
                .unwrap();
            assert!(deg.degraded_mode);
            assert_eq!(deg.status, "degraded_reconciliation_queued");

            let (norm, _) = svc
                .execute("t-ok", "actor-o", "idem-ok", sample_req())
                .unwrap();
            assert!(!norm.degraded_mode);
            assert_eq!(norm.status, "reconciled_balanced");
            assert_eq!(svc.usage_ledger_len(), 2);
            (deg.id, norm.id)
        };

        let reloaded =
            FinancialXbrlReconcilerService::new(dir.path(), resilience, otel).expect("open 2");
        let fetched_deg = reloaded.get("t-deg", &deg_id).unwrap();
        let fetched_norm = reloaded.get("t-ok", &norm_id).unwrap();
        assert_eq!(fetched_deg.status, "degraded_reconciliation_queued");
        assert_eq!(fetched_norm.status, "reconciled_balanced");
        assert!(reloaded.audit_chain_valid("t-deg"));
        assert!(reloaded.audit_chain_valid("t-ok"));
        assert_eq!(reloaded.usage_ledger_len(), 2);
    }
}
