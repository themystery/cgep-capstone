# METADATA
# title: GAP-04 - PHI stores are recoverable (S3 versioning, DynamoDB PITR)
# description: >-
#   Every aws_s3_bucket must have an aws_s3_bucket_versioning that references it with
#   status Enabled, so overwritten or deleted objects can be restored. Every
#   aws_dynamodb_table must enable point_in_time_recovery.
# custom:
#   framework: soc2
#   controls:
#     - A1.2
#   nist_800_53:
#     - cp-9
#   secondary:
#     hipaa: ["164.308(a)(7)"]
#     cmmc_l2: ["MP.L2-3.8.9"]
#   gap: GAP-04
#   suite: gaps
#   severity: medium
#   remediation: >-
#     Add aws_s3_bucket_versioning { bucket = aws_s3_bucket.<name>.id
#     versioning_configuration { status = "Enabled" } }; add
#     point_in_time_recovery { enabled = true } to each DynamoDB table.
package compliance.soc2.gap04_recoverability

import data.compliance.lib
import rego.v1

deny contains msg if {
	some b in lib.resources("aws_s3_bucket")
	not lib.bucket_versioning_enabled(b.address)
	msg := sprintf(
		"[A1.2][GAP-04] %s: versioning is not Enabled. Overwritten or deleted objects are unrecoverable.",
		[b.address],
	)
}

deny contains msg if {
	some t in lib.resources("aws_dynamodb_table")
	not pitr_enabled(t)
	msg := sprintf(
		"[A1.2][GAP-04] %s: point_in_time_recovery is not enabled. Overwritten or deleted items are unrecoverable.",
		[t.address],
	)
}

pitr_enabled(t) if {
	some p in lib.blocks(t, "point_in_time_recovery")
	lib.const(p.enabled) == true
}
