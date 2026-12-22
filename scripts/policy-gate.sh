#!/usr/bin/env bash
# =============================================================================
# policy-gate.sh — Layer 2 gate for the Acme Health intake workload.
#
# 1. Checks the Rego suite itself: formatting, strict compile, unit tests,
#    lint, and that every gap policy's METADATA names framework, controls,
#    severity and remediation.
# 2. Evaluates a Terraform plan (JSON) with Conftest against every policy.
#
# Usage:
#   scripts/policy-gate.sh [--plan FILE] [--generate-plan] [--fixtures] [--out DIR]
#
#   --plan FILE       Plan JSON to gate (default: terraform/plan.json)
#   --generate-plan   Run terraform init/plan/show first (needs AWS credentials;
#                     set GITHUB_ORG or TF_VAR_github_org)
#   --fixtures        Self-test: the starter fixture must fail every gap and the
#                     hardened fixture must pass (no AWS needed)
#   --out DIR         Where results are written (default: evidence/gate-<UTC timestamp>)
#
# Exit codes: 0 = pass, 1 = policy violations in the plan, 2 = suite/tool error.
# SOC 2 CC8.1 (change management gate) | NIST cm-3, ca-7
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
POLICY_DIR="$REPO_ROOT/policies"
TF_DIR="$REPO_ROOT/terraform"
PLAN=""
OUT_DIR=""
GENERATE_PLAN=0
FIXTURES=0
GAP_IDS=(GAP-01 GAP-02 GAP-03 GAP-04 GAP-05 GAP-06 GAP-07 GAP-08)

usage() { sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
die() { echo "ERROR: $1" >&2; exit "${2:-2}"; }
need() { command -v "$1" >/dev/null 2>&1 || die "required tool not found on PATH: $1"; }

pick_python() {
  local p
  for p in python python3; do
    if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys' >/dev/null 2>&1; then
      echo "$p"; return 0
    fi
  done
  die "python not found"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --plan) PLAN="$2"; shift 2 ;;
    --generate-plan) GENERATE_PLAN=1; shift ;;
    --fixtures) FIXTURES=1; shift ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

need opa
need conftest
PY="$(pick_python)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/evidence/gate-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT_DIR"
SUITE_FAIL=0

run_step() {
  # run_step "<label>" <output-file> <command...>
  local label="$1" file="$2"; shift 2
  printf '  %-34s' "$label"
  if "$@" >"$file" 2>&1; then
    echo "PASS"
  else
    echo "FAIL  (see ${file#"$REPO_ROOT"/})"
    SUITE_FAIL=1
  fi
}

echo "== policy-gate =="
echo "   policies: ${POLICY_DIR#"$REPO_ROOT"/}"
echo "   results:  ${OUT_DIR#"$REPO_ROOT"/}"
echo
echo "-- 1. Rego suite checks"

run_step "opa fmt (no changes needed)" "$OUT_DIR/opa-fmt.txt" opa fmt --list --fail "$POLICY_DIR"
run_step "opa check --strict"          "$OUT_DIR/opa-check.txt" opa check --strict "$POLICY_DIR"
run_step "opa test"                    "$OUT_DIR/opa-test.txt" opa test "$POLICY_DIR" -v
opa test "$POLICY_DIR" --format=json >"$OUT_DIR/opa-test.json" 2>/dev/null || true
run_step "conftest verify"             "$OUT_DIR/conftest-verify.txt" conftest verify --policy "$POLICY_DIR"

if command -v regal >/dev/null 2>&1; then
  run_step "regal lint" "$OUT_DIR/regal.txt" regal lint --config-file "$REPO_ROOT/.regal/config.yaml" "$POLICY_DIR"
else
  printf '  %-34s%s\n' "regal lint" "SKIPPED (regal not installed)"
fi

opa inspect -a --format=json "$POLICY_DIR" >"$OUT_DIR/metadata.json" 2>&1 || true
run_step "metadata (framework/controls/...)" "$OUT_DIR/metadata-check.txt" \
  "$PY" - "$OUT_DIR/metadata.json" <<'EOF'
import json, pathlib, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
required = ("framework", "controls", "severity", "remediation")
seen, bad = set(), []
for a in data.get("annotations", []):
    ann = a.get("annotations", {})
    f = pathlib.Path(a.get("location", {}).get("file", "")).name
    if ann.get("scope") != "package" or f.endswith("_test.rego") or f == "lib.rego":
        continue
    seen.add(f)
    c = ann.get("custom", {})
    missing = [k for k in required if not c.get(k)]
    print(f"{f}: {'ok' if not missing else 'MISSING ' + ', '.join(missing)}")
    if missing:
        bad.append(f)
if not seen:
    print("no policy METADATA found"); sys.exit(1)
sys.exit(1 if bad else 0)
EOF

if [[ $SUITE_FAIL -ne 0 ]]; then
  echo
  echo "RESULT: suite checks failed; not evaluating a plan."
  exit 2
fi

# ---------------------------------------------------------------- fixtures
if [[ $FIXTURES -eq 1 ]]; then
  echo
  echo "-- 2. Fixture self-test"
  opa eval -d "$POLICY_DIR" --format raw "json.marshal(data.compliance.fixtures.starter)"  >"$OUT_DIR/starter.plan.json"
  opa eval -d "$POLICY_DIR" --format raw "json.marshal(data.compliance.fixtures.hardened)" >"$OUT_DIR/hardened.plan.json"
  conftest test --policy "$POLICY_DIR" --all-namespaces --output json "$OUT_DIR/starter.plan.json"  >"$OUT_DIR/starter-results.json"  || true
  conftest test --policy "$POLICY_DIR" --all-namespaces --output json "$OUT_DIR/hardened.plan.json" >"$OUT_DIR/hardened-results.json" || true
  "$PY" - "$OUT_DIR/starter-results.json" "$OUT_DIR/hardened-results.json" "${GAP_IDS[@]}" <<'EOF' || exit 2
import json, sys
def msgs(path, kind):
    return [f["msg"] for r in json.load(open(path, encoding="utf-8")) for f in (r.get(kind) or [])]
starter, hardened, gaps = sys.argv[1], sys.argv[2], sys.argv[3:]
sf = msgs(starter, "failures")
missing = [g for g in gaps if not any(f"[{g}]" in m for m in sf)]
hf = msgs(hardened, "failures")
print(f"  starter:  {len(sf)} failures; gaps not caught: {missing or 'none'}")
print(f"  hardened: {len(hf)} failures")
for m in hf: print("    " + m)
sys.exit(0 if not missing and not hf else 1)
EOF
  echo "  fixture self-test PASS"
  [[ -z "$PLAN" && $GENERATE_PLAN -eq 0 ]] && { echo; echo "RESULT: PASS (suite + fixtures)"; exit 0; }
fi

# ------------------------------------------------------------- plan source
if [[ $GENERATE_PLAN -eq 1 ]]; then
  need terraform
  echo
  echo "-- Generating plan (terraform, read-only AWS calls)"
  TF_ARGS=(-input=false -no-color -out=tfplan)
  [[ -n "${GITHUB_ORG:-}" ]] && TF_ARGS+=("-var=github_org=${GITHUB_ORG}")
  terraform -chdir="$TF_DIR" init -input=false -no-color >"$OUT_DIR/terraform-init.txt" 2>&1 \
    || die "terraform init failed (see $OUT_DIR/terraform-init.txt)"
  terraform -chdir="$TF_DIR" plan "${TF_ARGS[@]}" >"$OUT_DIR/terraform-plan.txt" 2>&1 \
    || die "terraform plan failed (see $OUT_DIR/terraform-plan.txt)"
  terraform -chdir="$TF_DIR" show -json tfplan >"$TF_DIR/plan.json"
  PLAN="$TF_DIR/plan.json"
  grep -E '^Plan:|No changes' "$OUT_DIR/terraform-plan.txt" || true
fi

PLAN="${PLAN:-$TF_DIR/plan.json}"
[[ -f "$PLAN" ]] || die "plan not found: $PLAN (use --plan FILE or --generate-plan)"
cp "$PLAN" "$OUT_DIR/plan.json"

# ------------------------------------------------------------------- gate
echo
echo "-- 2. Conftest gate on ${PLAN#"$REPO_ROOT"/}"
set +e
conftest test --policy "$POLICY_DIR" --all-namespaces --no-color "$OUT_DIR/plan.json" | tee "$OUT_DIR/conftest-results.txt"
GATE_RC=${PIPESTATUS[0]}
conftest test --policy "$POLICY_DIR" --all-namespaces --output json  "$OUT_DIR/plan.json" >"$OUT_DIR/conftest-results.json"
conftest test --policy "$POLICY_DIR" --all-namespaces --output junit "$OUT_DIR/plan.json" >"$OUT_DIR/conftest-results.xml"
set -e

echo
if [[ $GATE_RC -eq 0 ]]; then
  echo "RESULT: PASS (no policy violations)"
  exit 0
fi
echo "RESULT: FAIL (policy violations above; each message names the SOC 2 control and gap)"
exit 1
