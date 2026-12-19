data "aws_iam_policy_document" "outbound_replication" {

  statement {
    sid    = "S3ReplicateFrom${join("", regexall("[0-9A-Za-z]+", aws_s3_bucket.this.id))}Bucket"
    effect = "Allow"
    actions = [
      "s3:GetReplicationConfiguration",
      "s3:ListBucket"
    ]
    resources = [
      aws_s3_bucket.this.arn
    ]
  }

  statement {
    sid    = "S3ReplicateFrom${join("", regexall("[0-9A-Za-z]+", aws_s3_bucket.this.id))}Objects"
    effect = "Allow"
    actions = concat([
      "s3:GetObjectVersionForReplication",
      "s3:GetObjectVersionAcl",
      "s3:GetObjectVersionTagging",
      ], var.object_lock_config != null ? [
      // These are needed for outbound replication if object lock is enabled
      "s3:GetObjectRetention",
      "s3:GetObjectLegalHold",
    ] : [])
    resources = [
      "${aws_s3_bucket.this.arn}/*"
    ]
  }

  // If we're using a KMS key for decryption, the outbound replication needs
  // to be able to decrypt content that was encrypted using that key
  dynamic "statement" {
    for_each = local.uses_kms ? [1] : []

    content {
      sid    = "S3KmsReplicateFrom${join("", regexall("[0-9A-Za-z]+", aws_s3_bucket.this.id))}"
      effect = "Allow"
      actions = [
        "kms:Decrypt",
      ]
      resources = [
        local.kms_iam_resource,
      ]

      // Ensure it's coming from the S3 replication service
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values = [
          "s3.${local.region}.${data.aws_partition.current.dns_suffix}",
        ]
      }

      // Ensure the request is for the right bucket
      condition {
        test     = "ArnLike"
        variable = "kms:EncryptionContext:aws:s3:arn"
        values = [
          aws_s3_bucket.this.arn,
          "${aws_s3_bucket.this.arn}/*",
        ]
      }

      // If we're using an AWS managed KMS key, ensure the correct alias is specified,
      // because the resource is open
      dynamic "condition" {
        for_each = local.uses_aws_managed_kms ? [1] : []
        content {
          test     = "ForAnyValue:StringEquals"
          variable = "kms:ResourceAliases"
          values = [
            "alias/aws/s3",
          ]
        }
      }
    }
  }
}

data "aws_iam_policy_document" "inbound_replication" {

  statement {
    sid    = "S3ReplicateObjectTo${join("", regexall("[0-9A-Za-z]+", aws_s3_bucket.this.id))}"
    effect = "Allow"
    actions = [
      "s3:ReplicateObject",
    ]
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]

    // Only allow replication if the object is encrypted with the specified algorithm
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-server-side-encryption"
      values = [
        var.encryption_algorithm,
      ]
    }
  }

  statement {
    sid    = "S3ReplicateDeleteAndTagsTo${join("", regexall("[0-9A-Za-z]+", aws_s3_bucket.this.id))}"
    effect = "Allow"
    actions = [
      "s3:ReplicateDelete",
      "s3:ReplicateTags",
    ]
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]
  }

  // If we're using a KMS key for decryption, the inbound replication needs
  // to be able to encrypt content using that key
  dynamic "statement" {
    for_each = local.uses_kms ? [1] : []

    content {
      sid    = "S3KmsReplicateTo${join("", regexall("[0-9A-Za-z]+", aws_s3_bucket.this.id))}"
      effect = "Allow"
      actions = concat([
        "kms:Encrypt",
        "kms:GenerateDataKey",
        ], local.uses_bucket_key ? [
        // Replication requires Decrypt on a destination bucket that uses a bucket key
        "kms:Decrypt",
      ] : [])
      resources = [
        local.kms_iam_resource,
      ]

      // Ensure it's coming from the S3 replication service
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values = [
          "s3.${local.region}.${data.aws_partition.current.dns_suffix}",
        ]
      }

      // Ensure the request is for the right bucket
      condition {
        test     = "ArnLike"
        variable = "kms:EncryptionContext:aws:s3:arn"
        values = [
          aws_s3_bucket.this.arn,
          "${aws_s3_bucket.this.arn}/*",
        ]
      }

      // If we're using an AWS managed KMS key, ensure the correct alias is specified,
      // because the resource is open
      dynamic "condition" {
        for_each = local.uses_aws_managed_kms ? [1] : []
        content {
          test     = "ForAnyValue:StringEquals"
          variable = "kms:ResourceAliases"
          values = [
            "alias/aws/s3",
          ]
        }
      }
    }
  }
}
