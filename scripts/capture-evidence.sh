#!/usr/bin/env bash
# =============================================================================
# capture-evidence.sh — build, sign and vault the evidence for one run.
#
# 1. Runs policy-gate.sh (Rego suite checks + Conftest on the plan).
# 2. Validates the OSCAL component and profile (compliance-trestle) and checks
#    the chain: rego-policy -> real package, gap policies cited, controls in profile.
# 3. Writes manifest.json (run metadata, tool versions, SHA-256 of every file).
# 4. Bundles evidence-<run>.tar.gz + .sha256, signs it with Cosign.
# 5. Uploads bundle, digest, signature and receipt.json (with the S3 VersionId)
#    to s3://<vault>/runs/<run_id>/.
#
# A failed gate is still captured and vaulted (failures are evidence too);
# the script then exits non-zero so CI fails.
#
# Usage:
#   scripts/capture-evidence.sh [--plan FILE] [--generate-plan] [--run-id ID]
#                               [--sign keyless|key|none] [--key FILE]
#                               [--vault NAME] [--no-upload] [--out-dir DIR]
#
#   --sign keyless  Cosign keyless (default; in GitHub Actions uses the workflow's
#                   OIDC token, locally opens a browser to sign in)
#   --sign key      Cosign key pair (--key cosign.key; COSIGN_PASSWORD from env)
#   --vault NAME    Default: $EVIDENCE_VAULT, else `terraform output evidence_vault_name`
#   --no-upload     Build and sign locally only (e.g. before Layer 1 is applied)
#
# Exit codes: 0 = captured and gate passed, 1 = captured but gate/OSCAL failed,
#             2 = capture itself failed.
# SOC 2 CC4.1, CC7.2 | NIST ca-7, au-9, au-11
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_DIR="$REPO_ROOT/terraform"
OSCAL_COMP="$REPO_ROOT/oscal/components/component-definition.json"
OSCAL_PROF="$REPO_ROOT/oscal/profiles/cge-p-minimum.json"

PLAN_ARGS=()
SIGN_MODE="keyless"
COSIGN_KEY=""
VAULT="${EVIDENCE_VAULT:-}"
UPLOAD=1
OUT_ROOT="$REPO_ROOT/evidence"
if [[ -n "${GITHUB_RUN_ID:-}" ]]; then
  RUN_ID="gh-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT:-1}"
else
  RUN_ID="local-$(date -u +%Y%m%dT%H%M%SZ)"
fi

usage() { sed -n '2,31p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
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

# Python that has compliance-trestle: $OSCAL_PYTHON, then the repo/parent venv.
pick_trestle_python() {
  local c
  for c in "${OSCAL_PYTHON:-}" \
           "$REPO_ROOT/.venv/Scripts/python.exe" "$REPO_ROOT/.venv/bin/python" \
           "$REPO_ROOT/../.venv/Scripts/python.exe" "$REPO_ROOT/../.venv/bin/python" \
           "$REPO_ROOT/../../.venv/Scripts/python.exe" "$REPO_ROOT/../../.venv/bin/python" \
           "$PY"; do
    [[ -n "$c" ]] || continue
    if { [[ -x "$c" ]] || command -v "$c" >/dev/null 2>&1; } && "$c" -c 'import trestle' >/dev/null 2>&1; then
      echo "$c"; return 0
    fi
  done
  return 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --plan) PLAN_ARGS+=(--plan "$2"); shift 2 ;;
    --generate-plan) PLAN_ARGS+=(--generate-plan); shift ;;
    --run-id) RUN_ID="$2"; shift 2 ;;
    --sign) SIGN_MODE="$2"; shift 2 ;;
    --key) COSIGN_KEY="$2"; shift 2 ;;
    --vault) VAULT="$2"; shift 2 ;;
    --no-upload) UPLOAD=0; shift ;;
    --out-dir) OUT_ROOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

case "$SIGN_MODE" in
  keyless|none) ;;
  key) [[ -n "$COSIGN_KEY" && -f "$COSIGN_KEY" ]] || die "--sign key needs --key FILE (cosign.key)" ;;
  *) die "--sign must be keyless, key or none" ;;
esac

PY="$(pick_python)"
[[ "$SIGN_MODE" != "none" ]] && need cosign
need tar
need sha256sum

EVID="$OUT_ROOT/$RUN_ID"
BUNDLE_NAME="evidence-${RUN_ID}.tar.gz"
BUNDLE="$OUT_ROOT/$BUNDLE_NAME"
mkdir -p "$EVID/policy" "$EVID/oscal"
COMMIT="${GITHUB_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo uncommitted)}"
CAPTURED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo "== capture-evidence =="
echo "   run_id: $RUN_ID"
echo "   commit: $COMMIT"
echo "   output: ${EVID#"$REPO_ROOT"/}"
echo

# ------------------------------------------------------------ 1. gate
echo "-- 1. Policy gate"
set +e
"$REPO_ROOT/scripts/policy-gate.sh" "${PLAN_ARGS[@]}" --out "$EVID/policy"
GATE_RC=$?
set -e
[[ $GATE_RC -eq 2 ]] && echo "   (gate reported a suite/tool error; capturing what exists)"

# ------------------------------------------------------------ 2. OSCAL
echo
echo "-- 2. OSCAL validation"
cp "$OSCAL_COMP" "$OSCAL_PROF" "$EVID/oscal/"
OSCAL_RC=0
if TPY="$(pick_trestle_python)"; then
  set +e
  "$TPY" - "$OSCAL_COMP" "$OSCAL_PROF" "$REPO_ROOT/policies" >"$EVID/oscal/oscal-validate.txt" 2>&1 <<'EOF'
import json, pathlib, re, sys
import trestle
from trestle.oscal.component import ComponentDefinition
from trestle.oscal.profile import Profile
comp_p, prof_p, pol_dir = map(pathlib.Path, sys.argv[1:])
print(f"compliance-trestle {trestle.__version__}")
ComponentDefinition.oscal_read(comp_p); print(f"schema OK: {comp_p.name}")
Profile.oscal_read(prof_p);             print(f"schema OK: {prof_p.name}")
doc  = json.loads(comp_p.read_text(encoding="utf-8"))["component-definition"]
prof = set(json.loads(prof_p.read_text(encoding="utf-8"))["profile"]["imports"][0]["include-controls"][0]["with-ids"])
pkgs = {m.group(1) for f in pol_dir.glob("*.rego")
        for m in [re.search(r"^package\s+(\S+)", f.read_text(encoding="utf-8"), re.M)] if m}
ctrls, refs, broken = set(), set(), []
for comp in doc["components"]:
    for ci in comp["control-implementations"]:
        for r in ci["implemented-requirements"]:
            ctrls.add(r["control-id"])
            for p in r.get("props", []):
                if p["name"] == "rego-policy":
                    refs.add(p["value"])
                    if p["value"] not in pkgs: broken.append(p["value"])
            for l in r.get("links", []):
                if l["rel"] == "policy" and not (comp_p.parent / l["href"]).resolve().exists():
                    broken.append(l["href"])
gap = {p for p in pkgs if p.startswith("compliance.soc2.")}
checks = {
    "rego-policy refs and policy links resolve": not broken,
    "every gap policy cited in OSCAL": gap <= refs,
    "every OSCAL control selected in profile": ctrls <= prof,
}
for k, v in checks.items(): print(f"{'OK  ' if v else 'FAIL'} {k}")
if broken: print("  broken:", broken)
if not gap <= refs: print("  uncited:", sorted(gap - refs))
if not ctrls <= prof: print("  not in profile:", sorted(ctrls - prof))
sys.exit(0 if all(checks.values()) else 1)
EOF
  OSCAL_RC=$?
  set -e
  sed 's/^/   /' "$EVID/oscal/oscal-validate.txt"
else
  echo "compliance-trestle not found (set OSCAL_PYTHON); OSCAL validation skipped" | tee "$EVID/oscal/oscal-validate.txt"
  OSCAL_RC=1
fi

# ------------------------------------------------------------ 3. manifest
echo
echo "-- 3. Manifest"
"$PY" - "$EVID" "$RUN_ID" "$COMMIT" "$CAPTURED_AT" "$GATE_RC" "$OSCAL_RC" <<'EOF'
import hashlib, json, pathlib, subprocess, sys
evid, run_id, commit, at, gate_rc, oscal_rc = sys.argv[1:]
evid = pathlib.Path(evid)
def ver(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip().splitlines()
        return out[0] if out else "unknown"
    except Exception:
        return "not installed"
files = {}
for f in sorted(evid.rglob("*")):
    if f.is_file() and f.name != "manifest.json":
        files[f.relative_to(evid).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
manifest = {
    "run_id": run_id, "commit": commit, "captured_at": at,
    "framework": "SOC 2 Trust Services Criteria (NIST SP 800-53 Rev 5 catalog)",
    "results": {
        "policy_gate": {"exit_code": int(gate_rc), "status": {0: "pass", 1: "violations", 2: "suite/tool error"}.get(int(gate_rc), "unknown")},
        "oscal": {"exit_code": int(oscal_rc), "status": "pass" if int(oscal_rc) == 0 else "fail"},
    },
    "tools": {
        "opa": ver(["opa", "version"]), "conftest": ver(["conftest", "--version"]),
        "regal": ver(["regal", "version"]), "terraform": ver(["terraform", "version"]),
        "cosign": ver(["cosign", "version"]),
    },
    "files": files,
}
(evid / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
print(f"   {len(files)} files hashed into manifest.json")
EOF

# ------------------------------------------------------------ 4. bundle + sign
echo
echo "-- 4. Bundle and sign"
tar czf "$BUNDLE" -C "$EVID" .
sha256sum "$BUNDLE" | awk '{print $1}' >"$BUNDLE.sha256"
echo "   $BUNDLE_NAME  sha256=$(cat "$BUNDLE.sha256")"

SIG_FILE=""
case "$SIGN_MODE" in
  keyless)
    cosign sign-blob --yes --bundle "$BUNDLE.sig.bundle" "$BUNDLE" >/dev/null
    SIG_FILE="$BUNDLE.sig.bundle"; echo "   signed (keyless)" ;;
  key)
    cosign sign-blob --yes --key "$COSIGN_KEY" --bundle "$BUNDLE.sig.bundle" "$BUNDLE" >/dev/null
    SIG_FILE="$BUNDLE.sig.bundle"; echo "   signed (key: $COSIGN_KEY)" ;;
  none)
    echo "   NOT signed (--sign none)" ;;
esac

# ------------------------------------------------------------ 5. vault
RECEIPT="$OUT_ROOT/receipt-${RUN_ID}.json"
VERSION_ID=""
KEY_PREFIX="runs/${RUN_ID}"
if [[ $UPLOAD -eq 1 ]]; then
  need aws
  echo
  echo "-- 5. Upload to vault"
  if [[ -z "$VAULT" ]]; then
    command -v terraform >/dev/null 2>&1 && VAULT="$(terraform -chdir="$TF_DIR" output -raw evidence_vault_name 2>/dev/null || true)"
  fi
  [[ -n "$VAULT" ]] || die "no vault: pass --vault, set EVIDENCE_VAULT, or apply Layer 1 (or use --no-upload)"
  aws s3 cp "$BUNDLE"        "s3://${VAULT}/${KEY_PREFIX}/${BUNDLE_NAME}" --only-show-errors
  aws s3 cp "$BUNDLE.sha256" "s3://${VAULT}/${KEY_PREFIX}/${BUNDLE_NAME}.sha256" --only-show-errors
  [[ -n "$SIG_FILE" ]] && aws s3 cp "$SIG_FILE" "s3://${VAULT}/${KEY_PREFIX}/${BUNDLE_NAME}.sig.bundle" --only-show-errors
  VERSION_ID="$(aws s3api head-object --bucket "$VAULT" --key "${KEY_PREFIX}/${BUNDLE_NAME}" --query VersionId --output text)"
  echo "   s3://${VAULT}/${KEY_PREFIX}/  (VersionId ${VERSION_ID})"
fi

"$PY" - "$RECEIPT" "$RUN_ID" "$VAULT" "${KEY_PREFIX}/${BUNDLE_NAME}" "$VERSION_ID" \
  "$(cat "$BUNDLE.sha256")" "$COMMIT" "$CAPTURED_AT" "$SIGN_MODE" "$GATE_RC" "$OSCAL_RC" <<'EOF'
import json, sys
(path, run_id, vault, key, version_id, sha, commit, at, sign, gate_rc, oscal_rc) = sys.argv[1:]
json.dump({
    "run_id": run_id, "vault": vault or None, "bundle_key": key,
    "version_id": version_id or None, "sha256": sha, "commit": commit,
    "captured_at": at, "signature": sign,
    "policy_gate_exit_code": int(gate_rc), "oscal_exit_code": int(oscal_rc),
}, open(path, "w", encoding="utf-8"), indent=2)
EOF
if [[ $UPLOAD -eq 1 ]]; then
  aws s3 cp "$RECEIPT" "s3://${VAULT}/${KEY_PREFIX}/receipt.json" --only-show-errors
fi

echo
echo "== Summary =="
echo "   policy gate: exit $GATE_RC    OSCAL: exit $OSCAL_RC"
echo "   bundle:  ${BUNDLE#"$REPO_ROOT"/}"
echo "   receipt: ${RECEIPT#"$REPO_ROOT"/}"
[[ $UPLOAD -eq 1 ]] && echo "   vault:   s3://${VAULT}/${KEY_PREFIX}/receipt.json"
[[ $UPLOAD -eq 1 ]] && echo "   verify:  scripts/verify-evidence.sh --vault ${VAULT} --run-id ${RUN_ID}"

if [[ $GATE_RC -ne 0 || $OSCAL_RC -ne 0 ]]; then
  echo "RESULT: evidence captured, but the gate or OSCAL validation FAILED"
  exit 1
fi
echo "RESULT: evidence captured; gate and OSCAL passed"
