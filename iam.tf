locals {
  kms_iam_resource = local.uses_aws_managed_kms ? "arn:${data.aws_partition.current.partition}:kms:${local.region}:${data.aws_caller_identity.current.account_id}:key/*" : local.used_kms_key_arn

  managed_kms_conditions = concat(
    [
      // Ensure it's accessed via the S3 service in the right region
      {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["s3.${local.region}.${data.aws_partition.current.dns_suffix}"]
      },
      // Ensure it's being used for the correct bucket
      {
        test     = "ArnLike"
        variable = "kms:EncryptionContext:aws:s3:arn"
        values   = [aws_s3_bucket.this.arn, "${aws_s3_bucket.this.arn}/*"]
      },
    ],
    local.uses_aws_managed_kms ? [
      // Ensure only the correct alias is used
      {
        test     = "ForAnyValue:StringEquals"
        variable = "kms:ResourceAliases"
        values   = ["alias/aws/s3"]
      },
  ] : [])
}

data "aws_iam_policy_document" "read" {
  // If we used a KMS key for the bucket, grant permissions on it
  dynamic "statement" {
    for_each = local.uses_kms ? [1] : []
    content {
      actions = [
        "kms:Decrypt"
      ]
      resources = [
        local.kms_iam_resource,
      ]
      dynamic "condition" {
        for_each = local.managed_kms_conditions
        content {
          test     = condition.value.test
          variable = condition.value.variable
          values   = condition.value.values
        }
      }
    }
  }

  // Grant permission to get objects
  statement {
    actions = [
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:GetObjectAttributes",
      "s3:GetObjectVersionAttributes",
      "s3:GetObjectTagging",
      "s3:GetObjectVersionTagging",
    ]
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]
  }
  // Grant permission to list objects
  statement {
    actions = [
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.this.arn,
    ]
  }
}

data "aws_iam_policy_document" "write" {
  // If we used a KMS key for the bucket, grant permissions on it
  dynamic "statement" {
    for_each = local.uses_kms ? [null] : []
    content {
      actions = [
        "kms:GenerateDataKey",
        // Required for multi-part SSE-KMS uploads
        "kms:Decrypt",
      ]
      resources = [
        local.kms_iam_resource,
      ]
      dynamic "condition" {
        for_each = local.managed_kms_conditions
        content {
          test     = condition.value.test
          variable = condition.value.variable
          values   = condition.value.values
        }
      }
    }
  }

  // Grant permission to put objects
  statement {
    actions = [
      "s3:PutObject"
    ]
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]
  }
}

data "aws_iam_policy_document" "delete" {
  // Grant permission to delete objects
  statement {
    actions = [
      "s3:DeleteObject"
    ]
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]
  }
}
