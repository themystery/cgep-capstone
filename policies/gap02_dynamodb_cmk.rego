# METADATA
# title: GAP-02 - DynamoDB tables encrypted with a customer-managed KMS key
# description: >-
#   Every aws_dynamodb_table must declare server_side_encryption with enabled = true
#   and a kms_key_arn pointing at a customer-managed key. Omitting the block means
#   the AWS-owned key; enabled without kms_key_arn means the AWS-managed aws/dynamodb key.
# custom:
#   framework: soc2
#   controls:
#     - CC6.1
#     - C1.1
#   nist_800_53:
#     - sc-28
#   secondary:
#     hipaa: ["164.312(a)(2)(iv)"]
#     cmmc_l2: ["SC.L2-3.13.11"]
#   gap: GAP-02
#   suite: gaps
#   severity: high
#   remediation: >-
#     Add server_side_encryption { enabled = true kms_key_arn = aws_kms_key.<key>.arn }
#     to the table.
package compliance.soc2.gap02_dynamodb_cmk

import data.compliance.lib
import rego.v1

deny contains msg if {
	some t in lib.resources("aws_dynamodb_table")
	not sse_enabled(t)
	msg := sprintf(
		"[CC6.1][GAP-02] %s: no server_side_encryption { enabled = true }. Table uses the AWS-owned key, not a key Acme controls.",
		[t.address],
	)
}

deny contains msg if {
	some t in lib.resources("aws_dynamodb_table")
	sse_enabled(t)
	not cmk_configured(t)
	msg := sprintf(
		"[CC6.1][GAP-02] %s: server_side_encryption has no customer-managed kms_key_arn (falls back to the AWS-managed aws/dynamodb key).",
		[t.address],
	)
}

sse_enabled(t) if {
	some s in lib.blocks(t, "server_side_encryption")
	lib.const(s.enabled) == true
}

cmk_configured(t) if {
	some s in lib.blocks(t, "server_side_encryption")
	e := object.get(s, "kms_key_arn", {})
	lib.references_type(e, "aws_kms_key.")
}

cmk_configured(t) if {
	some s in lib.blocks(t, "server_side_encryption")
	k := lib.const(object.get(s, "kms_key_arn", {}))
	is_string(k)
	regex.match(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/`, k)
}
