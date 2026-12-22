# METADATA
# title: Shared helpers for Terraform plan JSON
# description: >-
#   Resolves resources, cross-resource references and IAM policy statements
#   from `terraform show -json` output. Works on input.configuration
#   (references survive even when values are unknown at plan time) and falls
#   back to input.planned_values when a value is already known.
package compliance.lib

import rego.v1

cfg := object.get(input, ["configuration", "root_module", "resources"], [])

planned_list := object.get(input, ["planned_values", "root_module", "resources"], [])

# ---------------------------------------------------------------- lookup

resources(t) := {r |
	some r in cfg
	r.mode == "managed"
	r.type == t
}

config_by_address(addr) := r if {
	some r in cfg
	r.address == addr
}

planned(addr) := r.values if {
	some r in planned_list
	r.address == addr
}

# ----------------------------------------------------------- expressions

expr(r, field) := object.get(r, ["expressions", field], {})

# Nested blocks are arrays: resource-level under expressions, deeper levels
# directly on the parent block object.
blocks(r, name) := object.get(r, ["expressions", name], [])

sub_blocks(block, name) := object.get(block, name, [])

refs(e) := object.get(e, "references", [])

const(e) := object.get(e, "constant_value", null)

has_value(e) if count(refs(e)) > 0

has_value(e) if {
	c := const(e)
	not c in {null, "", []}
}

references(e, addr) if {
	some ref in refs(e)
	ref_matches(ref, addr)
}

ref_matches(ref, addr) if ref == addr

ref_matches(ref, addr) if startswith(ref, sprintf("%s.", [addr]))

references_type(e, prefix) if {
	some ref in refs(e)
	startswith(ref, prefix)
}

# Value of an expression: a literal, or the plan's value for a root-module
# variable it references (input.variables is always present in plan JSON).
value_of(e) := const(e) if const(e) != null

value_of(e) := v if {
	const(e) == null
	ref := refs(e)[0]
	startswith(ref, "var.")
	v := input.variables[substring(ref, 4, -1)].value
}

# Resolved value of e equals v. Negate this rule (`not lib.value_is(e, v)`)
# rather than `not lib.value_of(e) == v`: OPA lifts the call out of the `not`,
# so an undefined value_of would fail the whole rule instead of negating.
value_is(e, v) if value_of(e) == v

# True if any expression anywhere inside resource r references addr.
references_anywhere(r, addr) if {
	walk(object.get(r, "expressions", {}), [_, node])
	is_object(node)
	some ref in object.get(node, "references", [])
	ref_matches(ref, addr)
}

# A customer-managed KMS key: aws_kms_key / aws_kms_alias resource or a key ARN.
customer_key(e) if references_type(e, "aws_kms_key.")

customer_key(e) if references_type(e, "aws_kms_alias.")

customer_key(e) if {
	k := const(e)
	is_string(k)
	regex.match(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/`, k)
}

# apply_server_side_encryption_by_default blocks of an SSE configuration resource.
sse_defaults(enc) := {d |
	some rule in blocks(enc, "rule")
	some d in sub_blocks(rule, "apply_server_side_encryption_by_default")
}

# Bucket at addr is SSE-KMS encrypted with a customer-managed key.
bucket_cmk_encrypted(addr) if {
	some enc in attached("aws_s3_bucket_server_side_encryption_configuration", "bucket", addr)
	some d in sse_defaults(enc)
	const(d.sse_algorithm) in {"aws:kms", "aws:kms:dsse"}
	customer_key(object.get(d, "kms_master_key_id", {}))
}

# Bucket at addr has an aws_s3_bucket_versioning with status Enabled.
bucket_versioning_enabled(addr) if {
	some v in attached("aws_s3_bucket_versioning", "bucket", addr)
	some cfg in blocks(v, "versioning_configuration")
	const(cfg.status) == "Enabled"
}

# Resources of type t whose `field` references the resource at addr,
# e.g. attached("aws_s3_bucket_versioning", "bucket", "aws_s3_bucket.uploads").
attached(t, field, addr) := {r |
	some r in resources(t)
	references(expr(r, field), addr)
}

# ------------------------------------------------------- IAM statements
# Normalized statement: {"effect", "actions", "conditions": [{test, variable, values}]}

policy_statements(r, field) := cfg_doc_statements(r, field) | planned_statements(r, field)

# A policy is verifiable when it comes from an aws_iam_policy_document data
# source (readable in configuration) or its rendered JSON is known at plan time.
policy_verifiable(r, field) if references_type(expr(r, field), "data.aws_iam_policy_document.")

policy_verifiable(r, field) if is_string(planned(r.address)[field])

cfg_doc_statements(r, field) := {s |
	some ref in refs(expr(r, field))
	startswith(ref, "data.aws_iam_policy_document.")
	parts := split(ref, ".")
	doc := config_by_address(concat(".", array.slice(parts, 0, 3)))
	some st in object.get(doc, ["expressions", "statement"], [])
	s := cfg_statement(st)
}

cfg_statement(st) := {
	"effect": object.get(st, ["effect", "constant_value"], "Allow"),
	"actions": as_array(object.get(st, ["actions", "constant_value"], [])),
	"conditions": [cond |
		some c in object.get(st, "condition", [])
		cond := {
			"test": lower(object.get(c, ["test", "constant_value"], "")),
			"variable": lower(object.get(c, ["variable", "constant_value"], "")),
			"values": strs(as_array(object.get(c, ["values", "constant_value"], []))),
		}
	],
}

planned_statements(r, field) := {s |
	raw := planned(r.address)[field]
	is_string(raw)
	doc := json.unmarshal(raw)
	some st in as_array(object.get(doc, "Statement", []))
	s := json_statement(st)
}

json_statement(st) := {
	"effect": object.get(st, "Effect", "Allow"),
	"actions": as_array(object.get(st, "Action", [])),
	"conditions": [cond |
		some test, vars in object.get(st, "Condition", {})
		some variable, val in vars
		cond := {
			"test": lower(test),
			"variable": lower(variable),
			"values": strs(as_array(val)),
		}
	],
}

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

strs(xs) := [lower(sprintf("%v", [x])) | some x in xs]
