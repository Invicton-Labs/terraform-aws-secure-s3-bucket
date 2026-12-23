// This generates a policy that allows the key's owner account to have full access via IAM
data "aws_iam_policy_document" "kms" {
  source_policy_documents = var.kms_key_policy_json_documents
  statement {
    sid    = "EnableIAMAccessforOwnerAccount"
    effect = "Allow"
    actions = [
      "kms:*"
    ]
    resources = [
      "*"
    ]
    principals {
      type = "AWS"
      identifiers = [
        "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"
      ]
    }
  }

  // Allows CloudTrail to write data to the bucket using this key
  dynamic "statement" {
    for_each = length(local.cloudtrail_arns) > 0 ? [null] : []
    content {
      sid    = "EnableCloudTrailDescribeKeyAccess"
      effect = "Allow"
      actions = [
        "kms:DescribeKey",
      ]
      resources = [
        "*"
      ]
      principals {
        type = "Service"
        identifiers = [
          "cloudtrail.amazonaws.com"
        ]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = local.cloudtrail_arns
      }
    }
  }

  // Allows CloudTrail to write data to the bucket using this key
  dynamic "statement" {
    for_each = length(local.cloudtrail_arns) > 0 ? [null] : []
    content {
      sid    = "EnableCloudTrailWriteAccess"
      effect = "Allow"
      actions = [
        "kms:GenerateDataKey*",
      ]
      resources = [
        "*"
      ]
      principals {
        type = "Service"
        identifiers = [
          "cloudtrail.amazonaws.com"
        ]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = local.cloudtrail_arns
      }
      condition {
        test     = "StringLike"
        variable = "kms:EncryptionContext:aws:cloudtrail:arn"
        values = [
          "arn:${data.aws_partition.current.partition}:cloudtrail:*:${data.aws_caller_identity.current.account_id}:trail/*"
        ]
      }
    }
  }
}

resource "aws_kms_key" "this" {
  count  = var.create_new_kms_key ? 1 : 0
  region = local.region
  depends_on = [
    module.assert_source_kms_key,
  ]
  description                        = "Encryption key for the S3 bucket \"${aws_s3_bucket.this.bucket}\""
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  bypass_policy_lockout_safety_check = false
  deletion_window_in_days            = 30
  is_enabled                         = true
  enable_key_rotation                = true
  multi_region                       = true
  policy                             = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_replica_key" "this" {
  count  = var.create_replica_kms_key ? 1 : 0
  region = local.region
  depends_on = [
    module.assert_source_kms_key,
  ]
  description                        = "Encryption key for the S3 bucket \"${aws_s3_bucket.this.bucket}\""
  deletion_window_in_days            = 30
  primary_key_arn                    = var.kms_key_arn
  enabled                            = true
  bypass_policy_lockout_safety_check = false
  policy                             = data.aws_iam_policy_document.kms.json
}

data "aws_kms_key" "provided" {
  count  = module.kms_key_arn_provided.one_if_provided
  region = split(":", var.kms_key_arn)[3]
  key_id = var.kms_key_arn
}

data "aws_kms_key" "default" {
  count  = local.use_implicit_aws_managed_kms ? 1 : 0
  region = local.region
  key_id = "alias/aws/s3"
}

locals {
  // If the encryption algorithm is not AES256, then KMS is used.
  uses_kms = var.encryption_algorithm != "AES256"

  // Whether configuration selects the implicit aws/s3 default.
  use_implicit_aws_managed_kms = (
    local.uses_kms &&
    !var.create_new_kms_key &&
    !var.create_replica_kms_key &&
    !module.kms_key_arn_provided.provided
  )

  provided_key_is_customer_managed = module.kms_key_arn_provided.provided ? (
    data.aws_kms_key.provided[0].key_manager == "CUSTOMER"
  ) : false

  // Whether it uses a customer-managed KMS key.
  uses_customer_managed_kms = local.uses_kms && (
    // If we're creating a new one, it will be customer-managed by definition.
    var.create_new_kms_key ||
    // If we're creating a replica, it will also be customer-managed by definition.
    var.create_replica_kms_key ||
    // If we provided one explicitly and it's customer-managed, then clearly we're using a customer-managed key.
    local.provided_key_is_customer_managed
  )

  // Whether it uses an AWS-managed KMS key.
  uses_aws_managed_kms = local.uses_kms && !local.uses_customer_managed_kms

  // If KMS is used, figure out which key ARN is being used
  // If it's AWS-managed KMS, use the default key ARN.
  used_kms_key_arn = local.uses_aws_managed_kms ? data.aws_kms_key.default[0].arn : (
    // Otherwise, if it's customer-managed KMS, determine which customer key
    local.uses_customer_managed_kms ? (
      // If a new KMS key is created, use its ARN.
      var.create_new_kms_key ? aws_kms_key.this[0].arn : (
        // Otherwise, if a replica KMS key is created, use its ARN.
        var.create_replica_kms_key ? aws_kms_replica_key.this[0].arn : (
          // Otherwise, use the specified key ARN
          var.kms_key_arn
        )
      )
      // If it's neither AWS-managed nor customer-managed KMS, the key ARN will be null.
    ) : null
  )

  used_kms_key_id = local.used_kms_key_arn == null ? null : (
    split("/", local.used_kms_key_arn)[1]
  )

  // Only allow using a bucket key if KMS is used and the encryption algorithm is not aws:kms:dsse
  uses_bucket_key = local.uses_kms && var.encryption_algorithm != "aws:kms:dsse"
}

resource "aws_kms_alias" "this" {
  count         = length(aws_kms_key.this) + length(aws_kms_replica_key.this) > 0 ? 1 : 0
  region        = local.region
  name          = "alias/s3/${aws_s3_bucket.this.bucket}"
  target_key_id = length(aws_kms_key.this) > 0 ? aws_kms_key.this[0].arn : aws_kms_replica_key.this[0].arn
}
