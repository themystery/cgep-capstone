# Policy suite (Layer 2)

Primary framework: **SOC 2 Trust Services Criteria.** Each policy also lists NIST SP 800-53 Rev 5 IDs (the catalog the OSCAL component cites), plus HIPAA and CMMC L2 as secondary references.

The policies evaluate `terraform show -json` plan output. Each one has:
- a metadata block naming the framework, control IDs, severity and remediation
- its own `tests/<policy>_test.rego` with passing and failing fixtures
- deny messages that start with the control ID, for example `[CC6.1][GAP-01]`

## Gap policies

Each policy catches one gap from [GAPS.md](../GAPS.md). Each one fails the starter as shipped and passes the remediated config. It also fails again if the gap is re-introduced.

| Gap | Policy (package `compliance.soc2.*`) | SOC 2 | NIST | Denies |
|---|---|---|---|---|
| GAP-01 | [gap01_s3_cmk](gap01_s3_cmk.rego) | CC6.1, C1.1 | sc-28, sc-12 | S3 bucket without SSE-KMS under a customer-managed key (SSE-S3 and `aws/s3` fail) |
| GAP-02 | [gap02_dynamodb_cmk](gap02_dynamodb_cmk.rego) | CC6.1, C1.1 | sc-28 | DynamoDB table on the AWS-owned or AWS-managed key |
| GAP-03 | [gap03_s3_tls](gap03_s3_tls.rego) | CC6.7 | sc-8 | S3 bucket without a policy that denies `aws:SecureTransport = false` |
| GAP-04 | [gap04_recoverability](gap04_recoverability.rego) | A1.2 | cp-9 | S3 versioning not Enabled; DynamoDB without point-in-time recovery |
| GAP-05 | [gap05_lambda_vpc](gap05_lambda_vpc.rego) | CC6.6 | sc-7 | Lambda without `vpc_config`, or in a public subnet |
| GAP-06 | [gap06_lambda_resilience](gap06_lambda_resilience.rego) | CC7.2, A1.1 | si-4, sc-5 | Lambda without reserved concurrency, a DLQ, or Active X-Ray tracing |
| GAP-07 | [gap07_lambda_least_privilege](gap07_lambda_least_privilege.rego) | CC6.3 | ac-6 | Wildcard actions or broad managed policies on a Lambda execution role. Also denies policies it can't read in the plan (fails closed). |
| GAP-08 | [gap08_api_logging_throttling](gap08_api_logging_throttling.rego) | CC7.2, A1.1 | au-12, au-3, sc-5 | API stage without access logging or throttling. WAF is out of scope here: WAF can't attach to an HTTP API (OSCAL `sc-7`). |

## Layout

| Path | Purpose |
|---|---|
| `gap0*.rego` | Policies, one per gap |
| `lib.rego` (`compliance.lib`) | Shared helpers: reference resolution, variable values, IAM statement parsing |
| `tests/<policy>_test.rego` | Tests for each policy |
| `tests/fixtures.rego` | Shared plan-JSON fixtures: `starter` (main.tf as shipped) and `hardened` (remediated) |

## Running

```bash
# unit tests
opa test policies

# lint (repo config: ../.regal/config.yaml)
regal lint policies

# gate a real plan, from terraform/
terraform plan -out tfplan
terraform show -json tfplan > plan.json
conftest test --policy ../../policies --all-namespaces plan.json
```

## Design notes

- **Policies match resources by reference, not by value.** New resources have unknown names and ARNs at plan time, so policies follow references in `input.configuration`, for example the `aws_s3_bucket_versioning` whose `bucket` references `aws_s3_bucket.uploads`. They use `planned_values` only when a value is already known.
- **Policies fail closed.** If a policy needs to read something and can't (an IAM or bucket policy built with `jsonencode` over not-yet-known ARNs), it denies instead of passing. Build policies with `data.aws_iam_policy_document`, which can be read in the plan.
- **Negated value checks use `lib.value_is(e, v)`, never `not lib.value_of(e) == v`.** OPA lifts the function call out of a `not`, so an undefined value would fail the whole rule instead of negating it.
- **The policies use `sprintf`, not `$"..."` interpolation,** so they still run on Conftest v0.50, which the lab workflow pins.
