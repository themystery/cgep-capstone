# CGE-P Capstone: Acme Health Patient Intake API

For this capstone I added controls around the deliberately non-compliant Acme Health patient intake workload ([cgep-app-starter](README.md)). My aim was to make the same workload audit-defensible. This write-up covers the framework I chose, what I built in each layer, how I closed each gap in [GAPS.md](GAPS.md), how I verified the work, and what I still have left to do.

## Status at a glance

| Layer | What I built | Status |
|---|---|---|
| 1. GRC baseline (Terraform) | Customer-managed KMS keys, an Object Lock evidence vault, CloudTrail, monitoring, CI roles, and fixes for all 8 gaps | **Fully deployed to AWS.** All 60 resources created and all 4 starter changes made. A fresh plan shows no differences from the live account, and the API still works. |
| 2. Policy suite (Rego) | 8 policies, one per gap, with 39 unit tests | **Built and passing.** 0 failures on my real plan, and re-introduced gaps fail. |
| 3. Pipeline (GitHub Actions) | 3 scripts and a GitHub Actions workflow that check, sign and store evidence | **Scripts run end to end.** I captured a signed run into the vault and it passed every verification check. On GitHub, the workflow's first job (policy suite) passes; the AWS jobs are waiting on repository variables. |
| 4. OSCAL component | Component definition and profile | **Built.** 24 requirements across 3 components. It's schema-valid and linked to my policies. |

I closed all eight gaps in Terraform, and a policy detects each one. All eight fixes are live in AWS. One gap is only partly closed: **GAP-08**, because WAF can't attach to an API Gateway HTTP API (see [Residual risks](#residual-risks-and-planned-work)).

## 1. My primary framework: SOC 2 Trust Services Criteria

**Why I chose SOC 2.** Acme Health's near-term need is to win enterprise customers, and they ask vendors for a SOC 2 report. SOC 2 is also the best fit for an engineering-led control set: its criteria cover access (CC6), monitoring (CC7), change management (CC8) and availability (A1). Those map directly onto the infrastructure and pipeline controls I built.

**I recorded HIPAA and CMMC as secondary references.** The workload handles PHI, so every policy and OSCAL requirement I wrote also lists the matching HIPAA Security Rule citation and CMMC L2 practice. That keeps a HIPAA assessment cheap to produce later without changing my primary framework.

**My catalog choice.** AICPA doesn't publish an OSCAL catalog for SOC 2. Following [FRAMEWORKS.md](FRAMEWORKS.md), my OSCAL component cites the official **NIST SP 800-53 Rev 5** catalog for its control IDs. I tagged each requirement with the SOC 2 criteria it satisfies (`soc2-tsc`), plus `hipaa` and `cmmc-l2`. That way my control IDs resolve against a real catalog, and my SOC 2 mapping stays explicit.

## 2. Repository layout

| Path | Contents |
|---|---|
| [terraform/main.tf](terraform/main.tf) | The starter workload. **I left it unchanged.** |
| [kms.tf](terraform/kms.tf) | PHI key |
| [evidence-vault.tf](terraform/evidence-vault.tf) | Evidence key and Object Lock vault |
| [cloudtrail.tf](terraform/cloudtrail.tf) | Trail, its bucket and log group |
| [monitoring.tf](terraform/monitoring.tf) | Alarms and encrypted SNS topic |
| [oidc-trust.tf](terraform/oidc-trust.tf) | GitHub Actions OIDC roles |
| [hardening.tf](terraform/hardening.tf) | New resources that close gaps |
| [hardening_override.tf](terraform/hardening_override.tf) | Changes to the starter's own resources |
| [policies/](policies/) | My Rego policies, tests and [README](policies/README.md) |
| [oscal/](oscal/) | My [component definition](oscal/components/component-definition.json) and [profile](oscal/profiles/cge-p-minimum.json) |
| [scripts/](scripts/) | My policy gate, evidence capture and evidence verification scripts |
| [.github/workflows/grc-gate.yml](.github/workflows/grc-gate.yml) | My GitHub Actions workflow, which runs the scripts |

**Why I used an override file.** Terraform merges any file ending in `_override.tf` into the matching resources in `main.tf`. Using one let me keep `main.tf` exactly as shipped. Every fix I made to a starter resource is one labelled block, so a reviewer can see each change in isolation, and deleting a block re-introduces that gap for testing. I repeated the required arguments (`name`, `role`, `function_name`, `api_id`) with identical values so editors don't report false errors.

## 3. Layer 1: GRC baseline

### Customer-managed KMS keys (CC6.1)

I created **two keys and kept them separate on purpose**:

| Key | Encrypts |
|---|---|
| `aws_kms_key.phi` | S3 uploads, DynamoDB table, Lambda DLQ, API access logs |
| `aws_kms_key.evidence` | Evidence vault, CloudTrail logs and log group, security-alerts SNS topic |

Both rotate automatically every 365 days and have a 30-day deletion window. I gave administration only to the account root in the key policies and delegated every other use through IAM. The Lambda can use the PHI key only through S3, DynamoDB or SQS (`kms:ViaService`).

I split them to separate duties: a principal that can decrypt PHI doesn't, by default, get control of the audit record, and the reverse. I also explicitly denied the CI apply role any administration of the evidence key.

### Evidence vault: S3 Object Lock (CC4.1, CC7.2)

My vault (`acme-health-evidence-vault-*`) is where every pipeline run's signed evidence lands, under `runs/<run_id>/`.

- **Settings:** I turned on Object Lock at creation and versioning, encrypted it with the evidence key, fully blocked public access, and required TLS.
- **Deletion:** my bucket policy refuses bucket deletion to everyone except the account root.
- **CI access:** both CI roles share one upload-only policy (`PutObject`, `GetObject`, `ListBucket` under `runs/`).

**Why I chose GOVERNANCE mode.** In COMPLIANCE mode nobody, including root, can delete an object before its retention ends. That's the right setting for real evidence, but it would make my lab account impossible to tear down. GOVERNANCE normally lets anyone with `s3:BypassGovernanceRetention` delete locked objects, which would make the lock cosmetic.

To close that hole, **my bucket policy denies `s3:BypassGovernanceRetention` to every principal except the account root.** In practice the vault is write-once for every IAM user and role, including administrators and the pipeline. Only a root-account action can override it.

**I set retention to 1 day for the lab.** It's controlled by `var.evidence_retention_days`, and the mode by `var.evidence_lock_mode`. For production I'd use COMPLIANCE mode with **at least 400 days**, enough to cover a SOC 2 Type II observation period plus fieldwork, or **2190 days** where HIPAA §164.316(b)(2)'s six-year retention applies.

### CloudTrail (CC7.1, CC7.2)

- **Coverage:** my trail is multi-region, includes global service events, and records all management events, reads and writes.
- **PHI data events:** I added data events for every object operation in the uploads bucket and every item operation on the DynamoDB table, so each read or write of PHI can be traced to a person or role.
- **Integrity:** I turned on log-file validation, which produces signed digest files that make tampering detectable.
- **Storage:** I gave the trail a dedicated bucket encrypted with the evidence key and outside the CI apply role's bucket prefix. It's versioned, requires TLS, and only this trail can write to it.
- **Alerting feed:** I also send events to a CloudWatch log group encrypted with the evidence key (365-day retention), using a dedicated role.

### Monitoring and alerting (CC7.2, CC7.3)

I added **six security alarms** on CloudTrail events, based on the CIS AWS Foundations benchmark:
- root account use
- CloudTrail changes
- KMS key disabled, deleted or policy changed
- IAM policy changes
- S3 bucket policy, encryption or Object Lock changes
- bursts of unauthorized API calls (I set the threshold at 10 to avoid noise)

I also added **three workload alarms:** messages in the DLQ, Lambda errors, and API 5xx errors.

All alarms notify an SNS topic encrypted with the evidence key. An email subscription is optional (`var.alert_email`).

### CI roles: GitHub Actions OIDC (CC6.1, CC6.2, CC6.3, CC8.1)

**I didn't create any long-lived AWS keys.** GitHub Actions gets short-lived credentials through OIDC. My account already had the GitHub OIDC provider from an earlier lab, so I look it up rather than create it; AWS allows only one per account.

| Role | Who can assume it | What it can do |
|---|---|---|
| `gh-plan` | Any branch or PR in my repo | `ReadOnlyAccess` plus vault upload. **I explicitly denied it PHI reads** on the DynamoDB table and uploads bucket. |
| `gh-apply` | **Only `main` or the protected `production` environment** | Manage the workload's services in-region, buckets and IAM roles under `acme-health-intake-*`, and pass roles to Lambda only |

**The guardrails I put on `gh-apply`** (explicit denies):
- it can't modify either CI role (no privilege escalation)
- it can't stop, delete or reconfigure the trail
- it can't administer, disable or delete the evidence key, or grant itself new uses of it
- it can't delete, re-key, change retention of, or edit metric filters on the audit log groups

**I kept the audit layer outside the pipeline's reach.** I named the vault, CloudTrail bucket, alert topic and trail role with the `acme-health-*` prefix, not `acme-health-intake-*`, so `gh-apply` can't change them. I created them once as an administrator. The pipeline can read them in a plan, but it can't alter the evidence it's being audited on.

## 4. How I closed the gaps

GAPS.md describes three layers for addressing a gap. For every gap I used **all three**, a Terraform fix, a Rego policy and OSCAL documentation, except where the table notes otherwise.

| Gap | My Terraform fix | My Rego policy | OSCAL | SOC 2 | Status |
|---|---|---|---|---|---|
| **GAP-01** S3 on SSE-S3 | `aws_s3_bucket_server_side_encryption_configuration.uploads`: SSE-KMS with the PHI key and an S3 Bucket Key | [gap01_s3_cmk](policies/gap01_s3_cmk.rego) | sc-28, sc-12 | CC6.1, C1.1 | Closed |
| **GAP-02** DynamoDB on AWS-owned key | Override: `server_side_encryption` with the PHI key | [gap02_dynamodb_cmk](policies/gap02_dynamodb_cmk.rego) | sc-28 | CC6.1, C1.1 | Closed |
| **GAP-03** No TLS-only bucket policy | `aws_s3_bucket_policy.uploads`: denies `aws:SecureTransport = false` and TLS below 1.2. I made the vault and CloudTrail buckets deny non-TLS too. | [gap03_s3_tls](policies/gap03_s3_tls.rego) | sc-8 | CC6.7 | Closed |
| **GAP-04** No versioning | `aws_s3_bucket_versioning.uploads`, plus DynamoDB point-in-time recovery | [gap04_recoverability](policies/gap04_recoverability.rego) | cp-9 | A1.2 | Closed |
| **GAP-05** Lambda outside the VPC | Override: `vpc_config` in the private subnets. A private route table with S3 and DynamoDB gateway endpoints. A security group with no ingress, egress only on 443 to the endpoint prefix lists. | [gap05_lambda_vpc](policies/gap05_lambda_vpc.rego) | sc-7 | CC6.6 | Closed |
| **GAP-06** No concurrency limit, DLQ or X-Ray | Override: reserved concurrency, `dead_letter_config` (SQS encrypted with the PHI key), `tracing_config` set to Active. Plus alarms on DLQ depth and Lambda errors. | [gap06_lambda_resilience](policies/gap06_lambda_resilience.rego) | si-4, sc-5 | CC7.2, A1.1 | Closed |
| **GAP-07** `dynamodb:*` and `s3:*` | Override: the inline policy now uses `data.aws_iam_policy_document.lambda_inline`, which grants exactly `dynamodb:PutItem`, `s3:PutObject` on `uploads/*`, `sqs:SendMessage` and KMS use through `kms:ViaService` | [gap07_lambda_least_privilege](policies/gap07_lambda_least_privilege.rego) | ac-6 | CC6.3 | Closed |
| **GAP-08** No access logs, throttling or WAF | Override: `access_log_settings` to an encrypted log group (365 days; I excluded request bodies because they contain PHI) and stage throttling. Plus an API 5xx alarm. | [gap08_api_logging_throttling](policies/gap08_api_logging_throttling.rego) | au-12, au-3, sc-5; WAF under sc-7 | CC7.2, A1.1 | **Partly closed.** I documented WAF as a residual risk in OSCAL. |

**Why I changed the shape of GAP-07's policy.** My first version built the Lambda policy with `jsonencode(...)`. That policy references the DLQ's ARN, which doesn't exist until apply, so the whole policy is unknown at plan time and my policy check couldn't see its actions.

I rebuilt it with an `aws_iam_policy_document` data source, which keeps the actions readable in the plan JSON. The permissions are identical; only my policy check's ability to verify them changed.

## 5. Layer 2: My policy suite

I wrote eight policies in [policies/](policies/), one per gap, all in the `compliance.soc2.*` namespace. My [policies README](policies/README.md) has the full reference.

**How I met the capstone criteria:**

| Criterion | How I met it |
|---|---|
| Metadata names framework, controls, severity and remediation | Every policy has a `# METADATA` block with `framework: soc2`, SOC 2 `controls`, `nist_800_53` IDs (matching my OSCAL), HIPAA and CMMC as secondary, `gap`, `severity` and `remediation`. I confirmed all blocks parse with `opa inspect`. |
| Own `_test.rego` with passing and failing fixtures | I wrote `policies/tests/<policy>_test.rego` for each policy. The passing fixture is my remediated config. The failing fixtures are the starter as shipped plus variants written inline in each file. |
| Catches a real gap | Each policy targets exactly one GAPS.md gap and fails the starter for that gap. |
| Deny message cites the control ID | Every message starts with the SOC 2 criterion and gap, for example `[CC6.1][GAP-01] aws_s3_bucket.uploads: ...`. Each message also says what to fix. |

**My design decisions:**
- **I match resources by reference, not by value.** New resources have unknown names and ARNs at plan time, so my policies follow references in `input.configuration`, for example "the versioning resource whose `bucket` references `aws_s3_bucket.uploads`". This works on a fresh plan and on one with existing state.
- **My policies fail closed.** If a policy can't read what it needs, it denies instead of passing. For example, an IAM or bucket policy built with `jsonencode` over values that aren't known yet.
- **I made them hard to bypass.** My tests confirm each of these fails:
  - SSE-S3, or the AWS-managed `aws/s3` key
  - a bucket policy with only Allow statements
  - versioning set to `Suspended`
  - a Lambda in a public subnet
  - concurrency set to `-1`
  - `PassThrough` tracing
  - wildcards hidden in a policy document or in rendered JSON
  - FullAccess or Admin managed policies on the Lambda role

  My GAP-07 policy checks only roles that Lambda can assume, so the CI role's broad permissions aren't flagged.
- **Compatibility:** I used `import rego.v1` and `sprintf`, not the newer `$"..."` interpolation, so my policies run on the Conftest v0.50 the lab workflow pins as well as on current OPA. I documented each Regal exception in [.regal/config.yaml](.regal/config.yaml).

**A bug I found and fixed while testing.** `not f(x) == v` doesn't behave as expected in Rego when `f(x)` is undefined. OPA moves the function call outside the `not`, so the whole rule fails instead of the negation succeeding. I added `lib.value_is(e, v)` to my shared library for negated checks, with regression tests.

**I built Layer 1 baseline policies, then removed them.** I wrote and tested policies for KMS rotation, CloudTrail settings and the vault's Object Lock, then deleted them. They didn't catch a GAPS.md gap, so they didn't meet the "real gap" criterion, and they weren't required. The Terraform resources they checked are unchanged.

## 6. Layer 3: My pipeline

**The idea in one sentence:** every change is checked against my policies, and the result is packed up, signed, and stored where nobody can edit or delete it.

The work is done by three scripts. The GitHub Actions workflow just runs them, so I can run exactly the same steps on my laptop.

### The three scripts

| Script | What it does, in plain terms | SOC 2 |
|---|---|---|
| [policy-gate.sh](scripts/policy-gate.sh) | **Checks the change.** First it makes sure my policies themselves are healthy, then it tests the Terraform plan against them. | CC8.1, CC7.1 |
| [capture-evidence.sh](scripts/capture-evidence.sh) | **Saves the proof.** Runs the gate and my OSCAL checks, packs the results into one file, signs it, and uploads it to the vault. | CC4.1, CC7.2 |
| [verify-evidence.sh](scripts/verify-evidence.sh) | **Checks the proof.** Downloads a stored run and confirms it's complete, unchanged, signed, and locked. This is what an auditor would run. | CC4.1, CC4.2 |

**1. policy-gate.sh: checks the change**
1. **Are my policies healthy?** Formatting (`opa fmt`), compile (`opa check --strict`), unit tests (`opa test`, `conftest verify`), lint (`regal lint`), and every policy has its framework, controls, severity and remediation filled in.
2. **Do my policies still catch the real gaps?** (`--fixtures`) The original starter must fail all 8 gaps, and my fixed version must pass. This needs no AWS access.
3. **Does this plan pass?** It runs Conftest on the plan and saves the results.

It finishes with one of three answers:

| Exit code | Meaning |
|---|---|
| `0` | Pass |
| `1` | The plan breaks a policy |
| `2` | Something in the tooling broke, so there's no verdict |

I kept "the plan is bad" (`1`) separate from "the check itself broke" (`2`), so a red result is never ambiguous.

**2. capture-evidence.sh: saves the proof**
1. Gives the run a name: `gh-<run id>-<attempt>-plan` (or `-apply`) on GitHub, `local-<time>` on my laptop.
2. Runs the gate, then checks my OSCAL files are valid and still point at real policies.
3. Writes a `manifest.json` listing every file with its fingerprint (SHA-256 hash) and the tool versions used.
4. Packs everything into one `.tar.gz` file and signs it with Cosign.
5. Uploads the file, its fingerprint, its signature and a `receipt.json` to `s3://<vault>/runs/<run name>/`. The receipt records the exact S3 version stored.

**Failed runs are saved too.** A blocked change is proof the control works, so it's stored like any other run, and the script then reports failure.

**3. verify-evidence.sh: checks the proof**

It asks six questions about a stored run:

| Check | The question it answers |
|---|---|
| Integrity | Is the file exactly what was uploaded? (fingerprints match) |
| Signature | Was it signed by the key or workflow I expect? |
| Lock | Is it under Object Lock, and is the vault set to lock by default? |
| Encryption | Is it encrypted with my evidence key? |
| Bypass | Is everyone except root blocked from overriding the lock? |
| Contents | Does every file inside match the manifest, and did that run pass? |

**I test the bypass block safely.** Trying to delete with the override would destroy the evidence if the protection were broken. Instead I ask AWS's IAM policy simulator whether the override would be allowed, and expect an explicit "deny".

### The workflow: [grc-gate.yml](.github/workflows/grc-gate.yml)

It has three jobs:

| Job | When it runs | AWS access | What it does |
|---|---|---|---|
| `policy-suite` | Every PR and push | None | Checks my policies are healthy and still catch all 8 gaps |
| `gate` | Every PR | `gh-plan` (read-only) | Plans the change, runs the gate, then signs, stores and verifies the evidence. It posts the result on the PR, and the PR goes red if a policy fails. |
| `apply` | A merge to `main` | `gh-apply` | Waits for a person to approve it in the protected `production` environment. Then it re-plans, re-checks, applies, and stores and verifies the apply evidence. |

**How it stays safe:**
- **No stored AWS keys.** Each job gets short-lived credentials through GitHub OIDC.
- **Minimum GitHub permissions.** The default is read-only. A job only gets permission to request an OIDC token, or to comment on the PR, if it needs it.
- **Re-checked before apply.** The apply job checks the exact plan it's about to apply, not the older one from the PR.
- **Pinned tools.** Every tool is pinned to a version, and its download is checked against its published fingerprint.
- **Two identities, two names.** The plan run and the apply run have different names, so one never overwrites the other.
- **No secrets in downloads.** Plans and logs contain my account ID, so they go only to the private vault. The downloadable GitHub artifact holds just the results, manifest and receipt.
- **Signed by the workflow, not a person.** On GitHub, Cosign signs with the workflow's own identity. The verify step checks that identity, so a bundle signed anywhere else fails.

**What it needs before it can run on GitHub:**
- This repository on my fork, `cgep-capstone`, on its `main` branch. **Done.** My OIDC roles only trust that repository and branch.
- Repository variables from my Terraform outputs: `AWS_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, `EVIDENCE_VAULT`.
- A `production` environment with required reviewers. That approval is the human sign-off for changes.
- Remote Terraform state (`TF_STATE_BUCKET`). Until then the `apply` job is skipped on purpose.

### First run on GitHub

Pushing to `main` started the workflow (run `51154213775`, on commit `69f4192`):

| Job | Result | Why |
|---|---|---|
| Policy suite (no AWS) | **Passed** | All suite checks passed; the starter was caught on all 8 gaps, and my fixed version had 0 failures |
| Plan, gate, sign, vault | Skipped | By design, it runs on pull requests, not pushes |
| Apply (production) | Skipped | By design, until I set `AWS_APPLY_ROLE_ARN` and `TF_STATE_BUCKET` |

### Running it locally: what happened

I ran the capture and verify scripts against my deployed vault.

**Signing:** I signed with my own key pair (`cosign.key` / `cosign.pub`), not keyless signing. Keyless signing from a laptop would put my personal email in Sigstore's public log permanently. With a key pair, only the public key goes there. The GitHub workflow uses keyless signing, which records the workflow's identity, not a person's.

**My first two attempts failed, and both failures were tooling problems, not policy problems:**

| Attempt | What went wrong | Fix |
|---|---|---|
| 1 | Regal couldn't find its config file when given a full path, so it flagged rules I had switched off on purpose | The script now passes `--config-file` |
| 2 | An editor had re-saved my policy files with Windows line endings, so `opa fmt` said they needed reformatting | Converted them back, and added `.gitattributes` so `.rego` and `.sh` files always use Unix line endings |

Attempt 2 was already uploaded, so it's still in the vault, marked as failed (exit code `2`). I left it there: the vault is meant to keep failures too.

**Attempt 3 passed**, and `verify-evidence.sh` passed every check. While verifying, I also fixed a Windows-only bug: the AWS CLI couldn't read a file path that Git Bash hadn't converted.

**After GAP-06 went live, I captured a new run** (`local-20261224T074259Z`) from the committed repository. It passed every check too (see [section 8](#8-how-i-verified-it)), and my OSCAL evidence links now point to it.

## 7. Layer 4: My OSCAL component

[oscal/components/component-definition.json](oscal/components/component-definition.json) is my OSCAL 1.1.3 component definition. It cites the NIST SP 800-53 Rev 5 catalog, and I tagged each requirement with its SOC 2 criteria.

| Component | Type | Requirements | Implemented | Partial | Planned |
|---|---|---|---|---|---|
| Intake workload GRC baseline (Terraform) | software | 15 | 11 | 3 (sc-7, au-9, au-11) | 1 (si-12) |
| CI/CD evidence pipeline (GitHub Actions + OIDC) | service | 5 | 3 | 2 (cm-3, ca-7) | 0 |
| Acme Health security policies and procedures | policy | 4 | 0 | 0 | 4 (ac-2, ir-4, ra-3, sa-9) |

**I linked each requirement back to the work:**
- an implementation status, with remarks stating any residual risk and my planned fix
- the SOC 2, HIPAA and CMMC references, and the gap ID
- the Terraform resources and files that implement it
- the Rego policy that enforces it (`rego-policy` tag plus a link to the `.rego` file)
- a link to the evidence in the vault (see below)

**How my evidence links work.** Every implemented or partial control (19 of them) links to the receipt of my passing evidence run:

`s3://acme-health-evidence-vault-731c25f1/runs/local-20261224T074259Z/receipt.json`

The receipt names the exact locked file, by its S3 version and fingerprint. Each link's label then says, in plain words, **what inside that file proves this control**. For example:

| Control | What the label says proves it |
|---|---|
| sc-28 (encryption at rest) | The Conftest results show the GAP-01 and GAP-02 policies passing, and the plan shows the PHI key on every store |
| ac-5 (separation of CI duties) | The plan shows the two CI roles and their limits. *Labelled "configuration only": no policy checks this.* |
| cm-3 (change gate) | The gate's verdict (20 passed, 0 failures) and the commit it checked. *Labelled "run by hand", not yet by GitHub.* |

**I labelled how strong each piece of proof is:**
- **10 controls are checked by a policy**, and their labels name it.
- **7 controls rely on the plan's configuration alone**, and their labels say so.
- **2 controls (cm-3, ca-7) are proved by the run itself:** the gate verdict, the manifest and the signature. Their labels say the run was by hand, not yet by GitHub.
- **Unfinished items would be labelled as such.** sc-5's label said "planned value" until the concurrency limit went live; it now says the limit is live and confirmed.

The 5 planned controls have no evidence link, because there's nothing to prove yet.

**I verified the chain:**
- my component and profile pass compliance-trestle's OSCAL schema checks
- every `rego-policy` value names a package that exists, and every policy link resolves
- all 8 gap policies are cited
- every control my component cites is selected in [oscal/profiles/cge-p-minimum.json](oscal/profiles/cge-p-minimum.json) (24 controls)
- no placeholder evidence links are left

**What I used OSCAL for, and what I didn't.** I documented process controls such as quarterly access review, incident response, risk assessment and vendor management (including the AWS BAA) as a `policy` component, because they can't be enforced in code. I didn't "close" any of the eight gaps with OSCAL alone. The one OSCAL-only item is WAF, which I recorded honestly as a partial `sc-7` with its compensating controls.

## 8. How I verified it

### Before deploying

| Check | Result |
|---|---|
| `terraform fmt -check`, `terraform validate` | Clean and valid |
| `terraform plan` (my real AWS account) | **60 to add, 4 to change, 0 to destroy.** The 4 changes are on the starter resources my override patches: API stage, DynamoDB table, Lambda permissions and Lambda function. |
| Conftest on my real plan | **20 passed, 0 failures** |
| Negative test | I removed uploads versioning and the Lambda's VPC setting from a copy of the plan. **GAP-04 and GAP-05 both failed with control-cited messages, and nothing else changed.** |
| `opa test` | 39 of 39 pass |
| `opa check --strict`, `opa fmt`, `regal lint` | Clean, no violations |
| OSCAL schema and link checks | Valid; all links resolve |

### Deploying (`terraform apply`)

| What | Result |
|---|---|
I deployed in two steps, because my new AWS account only allowed 5 Lambda runs at once.

| Step | Result |
|---|---|
| **First apply** | 59 of 60 resources created and 3 of 4 starter changes made. The Lambda moved into the private subnets with X-Ray and the DLQ, but setting its concurrency limit failed, as I expected: AWS won't let a function reserve any concurrency unless at least 5 stay free, and 5 was the whole account. |
| **Quota increase** | I asked AWS to raise the limit from 5 to 1,000. AWS support approved it. |
| **Second apply** | Exactly the 2 changes left: reserved concurrency set to 10, and the Lambda errors alarm created (it depends on the Lambda, so it was skipped the first time). |

**After both applies:**

| Check | Result |
|---|---|
| Lambda reserved concurrency | **10**, read back from AWS |
| CloudTrail | Logging (`IsLogging = true`) |
| Drift check | A fresh `terraform plan` shows **no changes**: the live account matches my code |
| Smoke test (the starter's own `make test` request) | **HTTP 200, `"status": "received"`.** The hardened API still works with the Lambda inside the VPC. |

### Evidence run (`local-20261224T074259Z`)

| Check | Result |
|---|---|
| Policy gate | **Pass.** All suite checks pass, and Conftest gives 0 failures on the post-deploy plan. |
| OSCAL | **Pass.** Both files valid; every policy link resolves. |
| Integrity | **Pass.** The file's fingerprint matches the receipt and the `.sha256` file. |
| Signature | **Pass.** It verifies with `cosign.pub`. |
| Lock | **Pass.** Locked (GOVERNANCE) until 2026-12-25. The vault locks new files by default. |
| Encryption | **Pass.** Encrypted with my evidence key. |
| Bypass block | **Pass.** AWS says the lock override is **explicitly denied**, even for my administrator user. |
| Contents | **Pass.** All 15 files match the manifest, and the run records commit `69f4192`, my final committed code. |

**Result: PASS, with 0 warnings.** Anyone can repeat this with:
```bash
scripts/verify-evidence.sh --vault acme-health-evidence-vault-731c25f1 \
  --run-id local-20261224T074259Z --key cosign.pub
```
From 2026-12-25 the lock check will show a warning, because my lab retention is only 1 day. That's expected.

My earlier run, `local-20261222T191126Z`, also passed every check. It's still in the vault, alongside the failed attempt.

## 9. My key decisions and trade-offs

- **SOC 2 primary, with an 800-53 catalog.** My control IDs resolve against an official catalog instead of an unofficial SOC 2 one, and my SOC 2 mapping stays explicit through tags.
- **An override file instead of editing `main.tf`.** The starter stays untouched, and I can remove each gap fix on its own.
- **Two KMS keys.** I kept PHI custody and audit custody separate.
- **GOVERNANCE mode with bypass denied to everyone but root.** This gets me near-COMPLIANCE immutability while I can still tear down my lab account. COMPLIANCE with 400 to 2190 days of retention is my documented production setting.
- **Audit resources outside the pipeline's reach.** Separate naming prefixes and explicit denies mean my CI system can't change the trail, the vault, the evidence key or the audit log groups.
- **Policies that fail closed.** Anything my policies can't verify counts as non-compliant.
- **A key pair for local signing, keyless in CI.** Signing from my laptop with a key keeps my email out of a permanent public log. In CI, keyless signing ties each bundle to the exact workflow that produced it.
- **Failures are stored too.** A failed or broken run is kept in the vault with its exit code, not thrown away.
- **Honest statuses in OSCAL.** For partial and planned items I say why and what's next, instead of claiming implementation.

## Residual risks and planned work

| Item | OSCAL | Risk | My plan |
|---|---|---|---|
| No WAF in front of the HTTP API | sc-7 (partial) | Requests aren't filtered at layer 7. Throttling and access logs compensate. | Move to a REST API, or put CloudFront with WAF managed rules in front |
| CloudTrail bucket has no Object Lock | au-9 (partial) | An administrator could delete log files. Log-file validation makes this detectable but doesn't prevent it. | COMPLIANCE-mode Object Lock in production, or deliver logs to a separate log-archive account |
| 1-day evidence retention (lab) | au-11 (partial) | Evidence would expire before an audit | COMPLIANCE mode with 400 or more days |
| AWS jobs haven't run on GitHub; state is local | cm-3, ca-7 (partial) | The policy suite runs on GitHub, but plans aren't yet gated and vaulted automatically on every PR. I've run evidence capture by hand. | Set the variables, move state to an S3 backend, export branch protection as evidence |
| No disposal schedule for PHI | si-12 (planned) | Old versions are kept forever | A lifecycle rule that expires old versions, matching a data-retention policy |
| Process controls | ac-2, ir-4, ra-3, sa-9 (planned) | I haven't documented access review, incident response, risk assessment or vendor management yet | Write them as procedures and store sign-offs in the vault |
| Restore testing | cp-9 remark | I haven't proven my backups are restorable | A point-in-time restore and an S3 version restore at least once a year, with results recorded |

## My next steps

1. **Move my Terraform state to an S3 backend** (named `acme-health-intake-*` so `gh-apply` can use it).
2. **Put the workflow live:**
   - set the repository variables
   - add reviewers to the `production` environment
   - open a test PR to watch the gate run
3. **Move my OSCAL evidence links to a GitHub run** once the workflow produces its first one. They point at my local run `local-20261224T074259Z` now.
4. **Write the four process documents**, and move their OSCAL requirements from planned to implemented.
