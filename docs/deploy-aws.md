# Deploying on AWS

## Deploying on Project 1 (`aws-zero-trust-landing-zone-tf`)

The `deploy/terraform/` root stack consumes Project 1 outputs and deploys the gateway into the existing zero-trust VPC without NAT:

| Deploy variable | Project 1 output | Type | Purpose |
| --- | --- | --- | --- |
| `vpc_id` | `vpc_id` | `string` | Target VPC |
| `vpc_cidr_block` | `vpc_cidr_block` | `string` | Egress/DNS rules within VPC |
| `public_subnet_ids` | `public_subnet_ids` | `list(string)` | Public ALB subnets |
| `private_subnet_ids` | `private_subnet_ids` | `list(string)` | Fargate tasks + RDS subnet group + new endpoints |
| `kms_key_arn` | `kms_key_arn` | `string` | RDS, Secrets Manager, CloudWatch Logs, ECR encryption |
| `interface_endpoint_ids` | `interface_endpoint_ids` | `map(string)` | Must contain `ecr.api`, `ecr.dkr`, `sts` (validated) |

Because Project 1 private subnets have no NAT and only S3/STS/ECR endpoints, the deploy stack additionally creates missing `logs`, `secretsmanager`, and `kms` interface endpoints in `private_subnet_ids` (deduplicated against `interface_endpoint_ids`, controlled by `create_missing_interface_endpoints`).

The stack builds:
- Public HTTPS-only ALB (TLS 1.2+ policy) with WAFv2 managed rules and KMS-encrypted access logs in a deployment-owned KMS-protected S3 bucket
- ECS Fargate cluster/service in private subnets (non-root `65532:65532`, read-only root filesystem, KMS-encrypted CloudWatch Logs, Secrets Manager injection, no public IP, ECS Exec disabled)
- Least-privilege execution role (ECR pull scoped to repo, log-stream writes scoped to log group, 4 secret reads scoped to secret ARNs, KMS decrypt via Secrets Manager) and a zero-permission task role
- KMS-encrypted RDS PostgreSQL 16 in private subnets with forced TLS, automated backups, enhanced monitoring, Performance Insights, IAM authentication, and CloudWatch log exports
- ECR repository (immutable tags, scan-on-push, KMS encryption, lifecycle policy) and clean lab teardown flags

Full deployment, image-push, KMS prerequisite, teardown, and local static validation instructions are in [`deploy/terraform/README.md`](../deploy/terraform/README.md). **CI never runs `terraform apply`**; it runs `fmt`, `init -backend=false`, `validate`, TFLint, and Checkov only.

## Before you deploy

- Set `approvers` through `TF_VAR_approvers`, not in a file you commit. See [Approvers](reference.md#approvers) for the format.
- The approval page is on a public load balancer and has no MFA. Restrict who can reach it if you can.
- Secrets Manager rotation is not set up. Rotate the signing key and database password together with a redeploy.
- The load balancer log bucket has no cross-region replication or logging of its own.
