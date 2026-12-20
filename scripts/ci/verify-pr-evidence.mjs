#!/usr/bin/env node
/**
 * Fail-closed PR evidence, diff hygiene, and JSON test report validator for tera-rrj.
 *
 * Usage:
 *   node scripts/ci/verify-pr-evidence.mjs [--pr-body <file>] [--diff <file>] [--test-report <file>]
 */

import fs from "node:fs";
import path from "node:path";

const MASTER_TRACKER_ISSUES = ["1", "2"];

const REQUIRED_PR_SECTIONS = [
  "## Summary",
  "## Acceptance Evidence",
  "## Negative-Case & Before-Fix Proof",
  "## Exact Verification Commands & Results",
  "## Mandatory 8-Item Checklist",
];

function parseArgs(argv) {
  const args = { prBody: null, diff: null, testReport: null };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--pr-body" && i + 1 < argv.length) {
      args.prBody = argv[++i];
    } else if (flag === "--diff" && i + 1 < argv.length) {
      args.diff = argv[++i];
    } else if (flag === "--test-report" && i + 1 < argv.length) {
      args.testReport = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: ${flag}`);
    }
  }
  if (!args.prBody && !args.diff && !args.testReport) {
    throw new Error(
      "At least one of --pr-body, --diff, or --test-report must be provided."
    );
  }
  return args;
}

export function validatePrBody(content) {
  const errors = [];
  if (!content || !content.trim()) {
    return ["PR body is empty."];
  }

  for (const heading of REQUIRED_PR_SECTIONS) {
    if (!content.includes(heading)) {
      errors.push(`Missing required PR template section: ${heading}`);
    }
  }

  // Unchecked checklist items
  const unchecked = content.match(/^\s*-\s*\[\s\]\s+.+$/gm);
  if (unchecked && unchecked.length > 0) {
    errors.push(
      `Found ${unchecked.length} unchecked checklist item(s) in PR body.`
    );
  }

  // Auto-close keywords targeting master tracker issues (#1, #2)
  const autoCloseRegex = new RegExp(
    `\\b(?:close|closes|closed|fix|fixes|fixed|resolve|resolves|resolved)\\s+#(?:${MASTER_TRACKER_ISSUES.join("|")})\\b`,
    "gi"
  );
  const forbiddenCloses = content.match(autoCloseRegex);
  if (forbiddenCloses) {
    errors.push(
      `Forbidden auto-close keyword on master tracker issue: ${forbiddenCloses.join(", ")}. Use "Part of #<tracker>" instead.`
    );
  }

  // Require negative-case / before-fix proof content
  const negIdx = content.indexOf("## Negative-Case & Before-Fix Proof");
  if (negIdx !== -1) {
    const nextHeadingIdx = content.indexOf("\n## ", negIdx + 10);
    const negSection =
      nextHeadingIdx === -1
        ? content.slice(negIdx)
        : content.slice(negIdx, nextHeadingIdx);
    const meaningfulLines = negSection
      .split("\n")
      .slice(1)
      .map((l) => l.replace(/<!--.*?-->/g, "").trim())
      .filter((l) => l.length > 10 && !l.endsWith(":"));
    if (meaningfulLines.length < 2) {
      errors.push(
        "Negative-Case & Before-Fix Proof section must document at least 2 concrete negative/before-fix proofs."
      );
    }
  }

  return errors;
}

export function validateDiff(diffText) {
  const errors = [];
  if (typeof diffText !== "string") {
    return ["Diff input is invalid."];
  }

  let currentFile = "";
  const lines = diffText.split("\n");

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    if (line.startsWith("+++ b/")) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (!line.startsWith("+") || line.startsWith("+++")) {
      continue;
    }

    const added = line.slice(1);
    const isValidatorOrTest =
      currentFile.startsWith("scripts/ci/") ||
      currentFile.startsWith("docs/") ||
      currentFile.startsWith("ci/") ||
      currentFile.includes("/tests/") ||
      currentFile.endsWith(".test.mjs") ||
      currentFile.endsWith(".test.ts") ||
      currentFile.endsWith(".md");

    const isWorkflow = currentFile.startsWith(".github/workflows/");
    const isSourceCode =
      /\.(rs|py|ts|tsx|js|jsx|mjs|cjs)$/.test(currentFile) && !isValidatorOrTest;

    // Hidden test skips / .only
    if (
      !currentFile.startsWith("scripts/ci/") &&
      !currentFile.endsWith(".md") &&
      /\b(?:it|test|describe)\.(?:skip|only)\s*\(/.test(added)
    ) {
      errors.push(
        `${currentFile}: forbidden skipped/focused test construct (${added.trim()})`
      );
    }

    // Rust #[ignore] on tests
    if (
      currentFile.endsWith(".rs") &&
      !currentFile.startsWith("scripts/ci/") &&
      /^\s*#\[ignore(?:\s*\(.*\))?\]/.test(added)
    ) {
      errors.push(`${currentFile}: forbidden #[ignore] attribute on Rust test`);
    }

    // continue-on-error: true in required workflows
    if (isWorkflow && /^\s*continue-on-error:\s*true\b/.test(added)) {
      errors.push(
        `${currentFile}: forbidden continue-on-error: true in GitHub Actions workflow`
      );
    }

    // Unresolved TODO/FIXME in added source lines
    if (
      isSourceCode &&
      /\b(?:TODO|FIXME)\b|todo!\s*\(|unimplemented!\s*\(/.test(added)
    ) {
      errors.push(
        `${currentFile}: unresolved TODO/FIXME/todo!/unimplemented! in added source line`
      );
    }

    // Spoofable raw identity/role headers read in API handlers
    if (
      isSourceCode &&
      /(?:x-actor-roles|x-actor-permissions|x-token-tenant|x-auth-roles)/i.test(
        added
      ) &&
      !/^\s*(\/\/|#|\/\*|\*)/.test(added)
    ) {
      errors.push(
        `${currentFile}: spoofable identity/role header referenced in source (${added.trim()})`
      );
    }

    // Non-cryptographic placeholder hashes (FNV-1a, MD5, toy hashes)
    if (
      isSourceCode &&
      /\b(?:fnv1a|fnv_1a|md5|Md5|createHash\s*\(\s*['"]md5['"]\s*\)|2166136261|14695981039346656037)\b/i.test(
        added
      ) &&
      !/^\s*(\/\/|#|\/\*|\*)/.test(added)
    ) {
      errors.push(
        `${currentFile}: non-cryptographic placeholder hash (FNV-1a/MD5) detected in source`
      );
    }
  }

  return errors;
}

export function validateTestReport(rawJson) {
  const errors = [];
  let report;
  try {
    report = JSON.parse(rawJson);
  } catch (err) {
    return [`Invalid JSON test report: ${err.message}`];
  }

  if (!report || typeof report !== "object") {
    return ["Test report JSON must be an object."];
  }

  const total =
    typeof report.total === "number"
      ? report.total
      : typeof report.numTotalTests === "number"
        ? report.numTotalTests
        : null;
  const passed =
    typeof report.passed === "number"
      ? report.passed
      : typeof report.numPassedTests === "number"
        ? report.numPassedTests
        : null;
  const failed =
    typeof report.failed === "number"
      ? report.failed
      : typeof report.numFailedTests === "number"
        ? report.numFailedTests
        : null;
  const skipped =
    typeof report.skipped === "number"
      ? report.skipped
      : typeof report.numPendingTests === "number"
        ? report.numPendingTests
        : 0;

  if (total === null || passed === null || failed === null) {
    errors.push(
      "Test report must include numeric total/passed/failed (or numTotalTests/numPassedTests/numFailedTests) counts."
    );
    return errors;
  }

  if (total <= 0) {
    errors.push(`Test report is empty (total=${total}); at least 1 test must run.`);
  }
  if (failed > 0) {
    errors.push(`Test report contains ${failed} failing test(s).`);
  }
  if (skipped > 0) {
    errors.push(`Test report contains ${skipped} skipped test(s).`);
  }
  if (passed !== total) {
    errors.push(
      `Test report passed (${passed}) does not equal total (${total}).`
    );
  }

  return errors;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const errors = [];

  if (args.prBody) {
    const body = fs.readFileSync(path.resolve(args.prBody), "utf8");
    errors.push(...validatePrBody(body));
  }
  if (args.diff) {
    const diff = fs.readFileSync(path.resolve(args.diff), "utf8");
    errors.push(...validateDiff(diff));
  }
  if (args.testReport) {
    const raw = fs.readFileSync(path.resolve(args.testReport), "utf8");
    errors.push(...validateTestReport(raw));
  }

  if (errors.length > 0) {
    console.error("PR_EVIDENCE_FAILED:");
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log("PR_EVIDENCE_PASSED");
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) ===
    path.resolve(new URL(import.meta.url).pathname)
) {
  main();
}
