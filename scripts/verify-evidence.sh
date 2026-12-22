#!/usr/bin/env bash
# =============================================================================
# verify-evidence.sh — prove a vaulted run's evidence is intact, signed and locked.
#
# Checks, for one run in the evidence vault:
#   1. Integrity   bundle SHA-256 == receipt == .sha256 file (exact VersionId)
#   2. Signature   cosign verify-blob (key or keyless identity)
#   3. Lock        object retention mode + retain-until on that version;
#                  vault default Object Lock configuration
#   4. Encryption  SSE-KMS with a customer-managed key
#   5. Bypass      s3:BypassGovernanceRetention is explicitly denied to the
#                  caller (IAM policy simulator; NON-destructive, no delete attempted)
#   6. Contents    every file matches manifest.json; reports the run's gate result
#
# Usage:
#   scripts/verify-evidence.sh --vault NAME --run-id ID
#                              [--key cosign.pub | --certificate-identity ID
#                               --certificate-oidc-issuer URL | --skip-signature]
#                              [--workdir DIR]
#
#   --vault NAME   Default: $EVIDENCE_VAULT, else `terraform output evidence_vault_name`
#   Keyless in GitHub Actions: identity is the workflow URL, e.g.
#     https://github.com/<org>/<repo>/.github/workflows/grc-gate.yml@refs/heads/main
#     issuer https://token.actions.githubusercontent.com
#
# Exit codes: 0 = all checks pass, 1 = a check failed, 2 = usage/tool error.
# SOC 2 CC4.1, CC7.2 | NIST au-9, au-11
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_DIR="$REPO_ROOT/terraform"
VAULT="${EVIDENCE_VAULT:-}"
RUN_ID=""
PUBKEY=""
CERT_ID=""
CERT_ISSUER=""
SKIP_SIG=0
WORKDIR=""

usage() { sed -n '2,27p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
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
    --vault) VAULT="$2"; shift 2 ;;
    --run-id) RUN_ID="$2"; shift 2 ;;
    --key) PUBKEY="$2"; shift 2 ;;
    --certificate-identity) CERT_ID="$2"; shift 2 ;;
    --certificate-oidc-issuer) CERT_ISSUER="$2"; shift 2 ;;
    --skip-signature) SKIP_SIG=1; shift ;;
    --workdir) WORKDIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

need aws
need sha256sum
need tar
PY="$(pick_python)"
[[ -n "$RUN_ID" ]] || die "--run-id is required"
if [[ -z "$VAULT" ]] && command -v terraform >/dev/null 2>&1; then
  VAULT="$(terraform -chdir="$TF_DIR" output -raw evidence_vault_name 2>/dev/null || true)"
fi
[[ -n "$VAULT" ]] || die "no vault: pass --vault or set EVIDENCE_VAULT"
if [[ $SKIP_SIG -eq 0 ]]; then
  need cosign
  [[ -n "$PUBKEY" || ( -n "$CERT_ID" && -n "$CERT_ISSUER" ) ]] \
    || die "signature check needs --key FILE, or --certificate-identity and --certificate-oidc-issuer (or --skip-signature)"
fi

WORKDIR="${WORKDIR:-$REPO_ROOT/evidence/verify-${RUN_ID}}"
mkdir -p "$WORKDIR"
PREFIX="runs/${RUN_ID}"
FAILS=0
WARNS=0
ok()   { printf '  %-12s PASS  %s\n' "$1" "$2"; }
bad()  { printf '  %-12s FAIL  %s\n' "$1" "$2"; FAILS=$((FAILS + 1)); }
warn() { printf '  %-12s WARN  %s\n' "$1" "$2"; WARNS=$((WARNS + 1)); }
json_get() { "$PY" -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); v=d.get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }

echo "== verify-evidence =="
echo "   vault:  s3://${VAULT}/${PREFIX}/"
echo "   workdir: ${WORKDIR#"$REPO_ROOT"/}"
echo

# ------------------------------------------------------------ receipt
aws s3 cp "s3://${VAULT}/${PREFIX}/receipt.json" "$WORKDIR/receipt.json" --only-show-errors \
  || die "receipt not found at s3://${VAULT}/${PREFIX}/receipt.json" 1
BUNDLE_KEY="$(json_get "$WORKDIR/receipt.json" bundle_key)"
VERSION_ID="$(json_get "$WORKDIR/receipt.json" version_id)"
RECEIPT_SHA="$(json_get "$WORKDIR/receipt.json" sha256)"
BUNDLE_NAME="$(basename "$BUNDLE_KEY")"
BUNDLE="$WORKDIR/$BUNDLE_NAME"
[[ -n "$BUNDLE_KEY" && -n "$VERSION_ID" && -n "$RECEIPT_SHA" ]] || die "receipt is missing bundle_key, version_id or sha256" 1
echo "   bundle: ${BUNDLE_KEY}  (VersionId ${VERSION_ID})"
echo

# ------------------------------------------------------------ 1. integrity
aws s3api get-object --bucket "$VAULT" --key "$BUNDLE_KEY" --version-id "$VERSION_ID" "$BUNDLE" >/dev/null
aws s3 cp "s3://${VAULT}/${BUNDLE_KEY}.sha256" "$BUNDLE.sha256" --only-show-errors
ACTUAL_SHA="$(sha256sum "$BUNDLE" | awk '{print $1}')"
FILE_SHA="$(tr -d '[:space:]' <"$BUNDLE.sha256")"
if [[ "$ACTUAL_SHA" == "$RECEIPT_SHA" && "$ACTUAL_SHA" == "$FILE_SHA" ]]; then
  ok "integrity" "sha256 ${ACTUAL_SHA:0:16}... matches receipt and .sha256"
else
  bad "integrity" "computed ${ACTUAL_SHA} | receipt ${RECEIPT_SHA} | .sha256 ${FILE_SHA}"
fi

# ------------------------------------------------------------ 2. signature
if [[ $SKIP_SIG -eq 1 ]]; then
  warn "signature" "skipped (--skip-signature)"
elif ! aws s3 cp "s3://${VAULT}/${BUNDLE_KEY}.sig.bundle" "$BUNDLE.sig.bundle" --only-show-errors 2>/dev/null; then
  bad "signature" "no .sig.bundle in the vault for this run"
else
  if [[ -n "$PUBKEY" ]]; then
    SIG_ARGS=(--key "$PUBKEY")
  else
    SIG_ARGS=(--certificate-identity "$CERT_ID" --certificate-oidc-issuer "$CERT_ISSUER")
  fi
  if cosign verify-blob "${SIG_ARGS[@]}" --bundle "$BUNDLE.sig.bundle" "$BUNDLE" >"$WORKDIR/cosign-verify.txt" 2>&1; then
    ok "signature" "cosign verify-blob succeeded"
  else
    bad "signature" "cosign verify-blob failed (see cosign-verify.txt)"
  fi
fi

# ------------------------------------------------------------ 3. lock
if aws s3api get-object-retention --bucket "$VAULT" --key "$BUNDLE_KEY" --version-id "$VERSION_ID" \
     --output json >"$WORKDIR/retention.json" 2>"$WORKDIR/retention.err"; then
  "$PY" - "$WORKDIR/retention.json" >"$WORKDIR/retention.txt" <<'EOF' && R=0 || R=$?
import json, sys
from datetime import datetime, timezone
r = json.load(open(sys.argv[1], encoding="utf-8"))["Retention"]
until = datetime.fromisoformat(r["RetainUntilDate"].replace("Z", "+00:00"))
print(f'{r["Mode"]} until {until.isoformat()}')
sys.exit(0 if until > datetime.now(timezone.utc) else 3)
EOF
  case $R in
    0) ok "lock" "object retention $(cat "$WORKDIR/retention.txt")" ;;
    3) warn "lock" "retention has EXPIRED ($(cat "$WORKDIR/retention.txt")); object is no longer WORM-protected" ;;
    *) bad "lock" "could not read retention" ;;
  esac
else
  bad "lock" "no retention on this object version ($(tr '\n' ' ' <"$WORKDIR/retention.err"))"
fi

if aws s3api get-object-lock-configuration --bucket "$VAULT" --output json >"$WORKDIR/lock-config.json" 2>/dev/null; then
  LOCK_DESC="$("$PY" -c 'import json,sys; c=json.load(open(sys.argv[1]))["ObjectLockConfiguration"]; d=c.get("Rule",{}).get("DefaultRetention",{}); print(c.get("ObjectLockEnabled"), d.get("Mode"), str(d.get("Days") or d.get("Years"))+(" days" if d.get("Days") else " years"))' "$WORKDIR/lock-config.json")"
  ok "lock-config" "vault default: ${LOCK_DESC}"
else
  bad "lock-config" "vault has no Object Lock configuration"
fi

# ------------------------------------------------------------ 4. encryption
SSE="$(aws s3api head-object --bucket "$VAULT" --key "$BUNDLE_KEY" --version-id "$VERSION_ID" \
        --query '[ServerSideEncryption,SSEKMSKeyId]' --output text)"
SSE_ALG="$(echo "$SSE" | awk '{print $1}')"
SSE_KEY="$(echo "$SSE" | awk '{print $2}')"
if [[ "$SSE_ALG" == aws:kms* && "$SSE_KEY" == arn:*:kms:*:key/* ]]; then
  ok "encryption" "${SSE_ALG} with ${SSE_KEY##*/}"
else
  bad "encryption" "expected aws:kms with a customer-managed key, got: ${SSE}"
fi

# ------------------------------------------------------------ 5. bypass denied
CALLER="$(aws sts get-caller-identity --query Arn --output text)"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
if [[ "$CALLER" == *":root" ]]; then
  warn "bypass" "caller is account root (root is intentionally exempt); run as an IAM principal to test"
else
  # Simulator needs the role ARN, not the assumed-role session ARN.
  SIM_ARN="$(echo "$CALLER" | sed -E 's#^arn:([^:]+):sts::([0-9]+):assumed-role/([^/]+)/.*#arn:\1:iam::\2:role/\3#')"
  PARTITION="$(echo "$CALLER" | cut -d: -f2)"
  # file:// paths are not converted by Git Bash on Windows; give the AWS CLI a native path.
  POLICY_FILE="$WORKDIR/bucket-policy.json"
  command -v cygpath >/dev/null 2>&1 && POLICY_FILE="$(cygpath -m "$POLICY_FILE")"
  if aws s3api get-bucket-policy --bucket "$VAULT" --query Policy --output text >"$WORKDIR/bucket-policy.json" 2>/dev/null \
     && DECISION="$(aws iam simulate-principal-policy \
          --policy-source-arn "$SIM_ARN" \
          --action-names s3:BypassGovernanceRetention \
          --resource-arns "arn:${PARTITION}:s3:::${VAULT}/${BUNDLE_KEY}" \
          --resource-policy "file://$POLICY_FILE" \
          --resource-owner "arn:${PARTITION}:iam::${ACCOUNT}:root" \
          --query 'EvaluationResults[0].EvalDecision' --output text 2>"$WORKDIR/simulate.err")"; then
    if [[ "$DECISION" == "explicitDeny" ]]; then
      ok "bypass" "s3:BypassGovernanceRetention -> explicitDeny for ${SIM_ARN##*/}"
    else
      bad "bypass" "s3:BypassGovernanceRetention -> ${DECISION} for ${SIM_ARN##*/} (expected explicitDeny)"
    fi
  else
    warn "bypass" "could not simulate (needs iam:SimulatePrincipalPolicy and s3:GetBucketPolicy; see simulate.err)"
  fi
fi

# ------------------------------------------------------------ 6. contents
mkdir -p "$WORKDIR/contents"
tar xzf "$BUNDLE" -C "$WORKDIR/contents"
"$PY" - "$WORKDIR/contents" >"$WORKDIR/contents.txt" <<'EOF' && C=0 || C=$?
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
bad = [p for p, h in m["files"].items()
       if not (root / p).is_file() or hashlib.sha256((root / p).read_bytes()).hexdigest() != h]
g = m["results"]["policy_gate"]; o = m["results"]["oscal"]
print(f'{len(m["files"])} files; mismatched: {bad or "none"}; '
      f'gate={g["status"]} (exit {g["exit_code"]}), oscal={o["status"]}; commit {m["commit"][:12]}')
sys.exit(1 if bad else (3 if g["exit_code"] or o["exit_code"] else 0))
EOF
case $C in
  0) ok "contents" "$(cat "$WORKDIR/contents.txt")" ;;
  3) warn "contents" "$(cat "$WORKDIR/contents.txt")  <- this run's gate/OSCAL failed (evidence is still valid)" ;;
  *) bad "contents" "$(cat "$WORKDIR/contents.txt")" ;;
esac

echo
if [[ $FAILS -eq 0 ]]; then
  echo "RESULT: PASS ($WARNS warning(s)) — evidence for ${RUN_ID} is intact, signed and locked"
  exit 0
fi
echo "RESULT: FAIL ($FAILS check(s) failed, $WARNS warning(s))"
exit 1
