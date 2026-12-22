# METADATA
# title: GAP-05 - Lambda functions run inside private VPC subnets
# description: >-
#   Every aws_lambda_function must declare vpc_config with subnet_ids and
#   security_group_ids. Subnets that auto-assign public IPs
#   (map_public_ip_on_launch = true) are not acceptable for a PHI workload.
# custom:
#   framework: soc2
#   controls:
#     - CC6.6
#   nist_800_53:
#     - sc-7
#   secondary:
#     hipaa: ["164.312(e)(1)"]
#     cmmc_l2: ["SC.L2-3.13.1"]
#   gap: GAP-05
#   suite: gaps
#   severity: high
#   remediation: >-
#     Add vpc_config { subnet_ids = aws_subnet.private[*].id
#     security_group_ids = [aws_security_group.<sg>.id] } to the function.
package compliance.soc2.gap05_lambda_vpc

import data.compliance.lib
import rego.v1

deny contains msg if {
	some f in lib.resources("aws_lambda_function")
	not in_vpc(f)
	msg := sprintf(
		"[CC6.6][GAP-05] %s: no vpc_config with subnet_ids and security_group_ids. The function runs in the default Lambda network, outside the VPC boundary.",
		[f.address],
	)
}

deny contains msg if {
	some f in lib.resources("aws_lambda_function")
	some v in lib.blocks(f, "vpc_config")
	some ref in lib.refs(object.get(v, "subnet_ids", {}))
	some s in lib.resources("aws_subnet")
	lib.ref_matches(ref, s.address)
	lib.const(object.get(s.expressions, "map_public_ip_on_launch", {})) == true
	msg := sprintf(
		"[CC6.6][GAP-05] %s: vpc_config uses public subnet %s (map_public_ip_on_launch = true). Use private subnets.",
		[f.address, s.address],
	)
}

in_vpc(f) if {
	some v in lib.blocks(f, "vpc_config")
	lib.has_value(object.get(v, "subnet_ids", {}))
	lib.has_value(object.get(v, "security_group_ids", {}))
}
