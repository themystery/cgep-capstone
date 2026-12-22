# METADATA
# title: GAP-01 - S3 buckets encrypted with a customer-managed KMS key
# description: >-
#   Every aws_s3_bucket must have an aws_s3_bucket_server_side_encryption_configuration
#   that references it, uses sse_algorithm aws:kms (or aws:kms:dsse), and names a
#   customer-managed key (aws_kms_key / aws_kms_alias resource or a key ARN).
#   SSE-S3 (AES256) and the AWS-managed aws/s3 key fail.
# custom:
#   framework: soc2
#   controls:
#     - CC6.1
#     - C1.1
#   nist_800_53:
#     - sc-28
#     - sc-12
#   secondary:
#     hipaa: ["164.312(a)(2)(iv)"]
#     cmmc_l2: ["SC.L2-3.13.11"]
#   gap: GAP-01
#   suite: gaps
#   severity: high
#   remediation: >-
#     Add aws_s3_bucket_server_side_encryption_configuration { bucket = aws_s3_bucket.<name>.id
#     rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms"
#     kms_master_key_id = aws_kms_key.<key>.arn } } }
package compliance.soc2.gap01_s3_cmk

import data.compliance.lib
import rego.v1

kms_algorithms := {"aws:kms", "aws:kms:dsse"}

deny contains msg if {
	some b in lib.resources("aws_s3_bucket")
	count(lib.attached("aws_s3_bucket_server_side_encryption_configuration", "bucket", b.address)) == 0
	msg := sprintf(
		"[CC6.1][GAP-01] %s: no aws_s3_bucket_server_side_encryption_configuration references this bucket. It relies on the AWS default (SSE-S3); PHI keys are not under customer custody.",
		[b.address],
	)
}

deny contains msg if {
	some b in lib.resources("aws_s3_bucket")
	some enc in lib.attached("aws_s3_bucket_server_side_encryption_configuration", "bucket", b.address)
	some d in lib.sse_defaults(enc)
	not lib.const(d.sse_algorithm) in kms_algorithms
	msg := sprintf(
		"[CC6.1][GAP-01] %s: sse_algorithm is %v; must be aws:kms with a customer-managed key.",
		[b.address, lib.const(d.sse_algorithm)],
	)
}

deny contains msg if {
	some b in lib.resources("aws_s3_bucket")
	some enc in lib.attached("aws_s3_bucket_server_side_encryption_configuration", "bucket", b.address)
	some d in lib.sse_defaults(enc)
	lib.const(d.sse_algorithm) in kms_algorithms
	not lib.customer_key(object.get(d, "kms_master_key_id", {}))
	msg := sprintf(
		"[CC6.1][GAP-01] %s: aws:kms without a customer-managed kms_master_key_id (falls back to the AWS-managed aws/s3 key).",
		[b.address],
	)
}
