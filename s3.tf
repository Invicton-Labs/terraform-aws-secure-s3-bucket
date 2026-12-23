resource "aws_s3_bucket" "this" {
  depends_on = [
    module.assert_single_kms_key,
    module.assert_no_existing_kms_if_new,
    module.assert_source_kms_key,
  ]
  bucket = var.use_reserved_namespace ? format("%s-%s-%s-an", var.name, data.aws_caller_identity.current.account_id, local.region) : (
    var.append_region_suffix ? format("%s-%s", var.name, local.region) : var.name
  )
  bucket_namespace = var.use_reserved_namespace ? "account-regional" : "global"
  force_destroy    = var.force_destroy
  tags             = var.tags_s3_bucket
}

resource "terraform_data" "mfa_delete_serial_number" {
  input = var.mfa_delete_serial_number
}

module "assert_mfa_delete_parameters" {
  source        = "Invicton-Labs/assertion/null"
  version       = "~>0.2.8"
  condition     = var.mfa_delete_enabled ? (var.mfa_delete_serial_number != null && var.mfa_delete_token_code != null) : true
  error_message = "If the `mfa_delete_enabled` variable is `true`, both the `mfa_delete_serial_number` and `mfa_delete_token_code` variables must be provided."
}

resource "aws_s3_bucket_versioning" "this" {
  depends_on = [
    module.assert_mfa_delete_parameters
  ]
  region = local.region
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status     = var.versioned ? "Enabled" : "Suspended"
    mfa_delete = var.mfa_delete_enabled ? "Enabled" : "Disabled"
  }
  mfa = var.mfa_delete_enabled ? "${var.mfa_delete_serial_number} ${var.mfa_delete_token_code}" : null
  lifecycle {
    ignore_changes = [
      // We ignore MFA as a field because it includes the 
      // MFA token code, which rotates regularly.
      mfa,
    ]
    replace_triggered_by = [
      // Since we're ignoring the MFA field, we explicitly trigger
      // a replace if the MFA delete device serial number changes.
      terraform_data.mfa_delete_serial_number
    ]
  }
}

// Check if the object lock configuration is provided.
module "object_lock_config_provided" {
  source  = "Invicton-Labs/input-provided/null"
  version = ">=v0.2.0"
  input   = var.object_lock_config
}
// Apply the object lock configuration if it is provided.
resource "aws_s3_bucket_object_lock_configuration" "this" {
  count  = module.object_lock_config_provided.one_if_provided
  region = local.region
  bucket = aws_s3_bucket.this.id
  // Ensure versioning is enabled before applying object lock configuration.
  depends_on = [aws_s3_bucket_versioning.this]
  rule {
    default_retention {
      mode  = var.object_lock_config.default_retention.mode
      days  = var.object_lock_config.default_retention.days
      years = var.object_lock_config.default_retention.years
      dynamic "default_event_hold" {
        for_each = var.object_lock_config.default_retention.default_event_hold != null ? [var.object_lock_config.default_retention.default_event_hold] : []
        content {
          days  = default_event_hold.value.days
          years = default_event_hold.value.years
        }
      }
    }
  }
}

resource "terraform_data" "kms_key" {
  triggers_replace = local.used_kms_key_arn
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  depends_on = [
    aws_s3_bucket_versioning.this
  ]
  region = local.region
  bucket = aws_s3_bucket.this.id
  rule {
    // Enable a bucket key if we're using KMS and not using DSSE (which prohibits bucket keys)
    bucket_key_enabled = local.uses_bucket_key
    // Block SSE-C encryption unless explicitly allowed.
    blocked_encryption_types = var.allow_sse_c ? ["NONE"] : ["SSE-C"]
    apply_server_side_encryption_by_default {
      sse_algorithm     = var.encryption_algorithm
      kms_master_key_id = local.used_kms_key_arn
    }
  }
  lifecycle {
    precondition {
      // Ensure the KMS key is in the right region
      condition = var.kms_key_arn == null || var.create_replica_kms_key || try(
        split(":", var.kms_key_arn)[3] == local.region, false
      )
      error_message = "The KMS key must be in the bucket's Region unless it is the source key for a new replica."
    }
    // Force resetting the encryption configuration if the KMS key changes.
    replace_triggered_by = [terraform_data.kms_key]
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  region                  = local.region
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = var.block_public_acls
  block_public_policy     = var.block_public_policy
  ignore_public_acls      = var.ignore_public_acls
  restrict_public_buckets = var.restrict_public_buckets
}

resource "aws_s3_bucket_ownership_controls" "this" {
  region = local.region
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = var.object_ownership
  }
}

// Create a bucket policy that requires all uploaded objects to be encrypted
data "aws_iam_policy_document" "this" {

  // Also apply all of the input policies, but don't let them override the security/encryption ones
  // Replace the BUCKET_ARN placeholder.
  source_policy_documents = [
    for policy in var.bucket_policy_json_documents :
    replace(policy, local.bucket_arn_placeholder, aws_s3_bucket.this.arn)
  ]

  // This statement grants all permissions to the owner account. While not strictly necessary,
  // it also serves to ensure that the policy is never empty, which would throw errors.
  statement {
    effect = "Allow"
    actions = [
      "s3:*"
    ]
    resources = [
      aws_s3_bucket.this.arn,
      "${aws_s3_bucket.this.arn}/*"
    ]
    principals {
      type = "AWS"
      identifiers = [
        "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"
      ]
    }
  }

  // Allow CloudTrail to do a bucket ACL check
  dynamic "statement" {
    for_each = length(local.cloudtrail_arns) > 0 ? [null] : []
    content {
      sid    = "AWSCloudTrailAclCheck"
      effect = "Allow"
      actions = [
        "s3:GetBucketAcl",
      ]
      resources = [
        aws_s3_bucket.this.arn,
      ]
      principals {
        type = "Service"
        identifiers = [
          "cloudtrail.amazonaws.com",
        ]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = local.cloudtrail_arns
      }
    }
  }

  // Allow CloudTrail to put objects
  dynamic "statement" {
    for_each = length(local.cloudtrail_arns) > 0 ? [null] : []
    content {
      sid    = "AWSCloudTrailWrite"
      effect = "Allow"
      actions = [
        "s3:PutObject",
      ]
      resources = [
        for cloudtrail in var.cloudtrails :
        "${aws_s3_bucket.this.arn}/${cloudtrail.s3_prefix != null ? "${cloudtrail.s3_prefix}/" : ""}AWSLogs/${data.aws_caller_identity.current.account_id}/*"
      ]
      principals {
        type = "Service"
        identifiers = [
          "cloudtrail.amazonaws.com",
        ]
      }
      condition {
        test     = "StringEquals"
        variable = "s3:x-amz-acl"
        values = [
          "bucket-owner-full-control",
        ]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = local.cloudtrail_arns
      }
    }
  }

  // If an encryption header is provided, ensure it matches the default
  statement {
    sid    = "DenyIncorrectEncryptionHeader"
    effect = "Deny"

    // It's uploading objects that we want to prevent (if the request doesn't meet the conditions)
    actions = [
      "s3:PutObject",
    ]

    // Apply this statement to ALL resources in the bucket
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]

    // The statement applies to EVERYTHING
    principals {
      type = "*"
      identifiers = [
        "*"
      ]
    }

    // Trigger this deny if the encryption header is provided (NOT NULL) AND
    condition {
      test     = "Null"
      variable = "s3:x-amz-server-side-encryption"
      values = [
        false,
      ]
    }

    // It's not using the right type of encryption
    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption"
      values = [
        var.encryption_algorithm
      ]
    }
  }

  // If we're using a customer-managed KMS key, ensure that the encryption header wasn't provided without also providing the correct KMS key ID 
  // (otherwise, it will try to use the default aws/s3 key)
  statement {
    sid    = "DenyKMSHeaderWithoutKeyID"
    effect = "Deny"

    // It's uploading objects that we want to prevent (if the request doesn't meet the conditions)
    actions = [
      "s3:PutObject",
    ]

    // Apply this statement to ALL resources in the bucket
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]

    // The statement applies to EVERYTHING
    principals {
      type = "*"
      identifiers = [
        "*"
      ]
    }

    // Trigger this deny if the encryption header is KMS AND
    condition {
      test     = "StringLike"
      variable = "s3:x-amz-server-side-encryption"
      values = [
        "aws:kms",
        // Catch sub-types like aws:kms:dsse
        "aws:kms:*",
      ]
    }

    // It's not providing a KMS key ID
    condition {
      test     = "Null"
      variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
      values = [
        true
      ]
    }
  }

  // If we're using KMS, then ensure that if a KMS key is provided, it matches the default
  dynamic "statement" {
    for_each = local.uses_customer_managed_kms ? [null] : []
    content {
      sid    = "DenyIncorrectKmsKeyId"
      effect = "Deny"
      principals {
        type = "*"
        identifiers = [
          "*"
        ]
      }
      actions = [
        "s3:PutObject",
      ]
      resources = [
        "${aws_s3_bucket.this.arn}/*",
      ]
      // Deny it if a key ID was provided, AND
      condition {
        test     = "Null"
        variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
        values = [
          false,
        ]
      }
      // The specified key ID doesn't match the expected one
      condition {
        test     = "StringNotEquals"
        variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
        values = [
          local.used_kms_key_arn,
          local.used_kms_key_id,
        ]
      }
    }
  }

  // If using KMS with the AWS default key (aws/s3), explicitly deny specifying a KMS key (should leave it blank to default)
  dynamic "statement" {
    for_each = local.uses_aws_managed_kms ? [null] : []
    content {
      sid    = "DenyExplicitKmsKeyInAwsManagedMode"
      effect = "Deny"
      actions = [
        "s3:PutObject",
      ]
      resources = [
        "${aws_s3_bucket.this.arn}/*",
      ]
      principals {
        type = "*"
        identifiers = [
          "*",
        ]
      }
      // Deny it if a key ID was provided, AND
      condition {
        test     = "Null"
        variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
        values = [
          false,
        ]
      }
      // The key ID given does not match the AWS managed key
      condition {
        test     = "StringNotEquals"
        variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
        values = [
          data.aws_kms_key.default[0].arn,
          data.aws_kms_key.default[0].id,
        ]
      }
    }
  }

  // Deny replication if the object encryption does not match the specified algorithm
  statement {
    sid    = "DenyIncorrectReplicaEncryption"
    effect = "Deny"
    actions = [
      "s3:ReplicateObject",
    ]
    resources = [
      "${aws_s3_bucket.this.arn}/*",
    ]

    principals {
      type = "*"
      identifiers = [
        "*",
      ]
    }

    condition {
      test     = "StringNotEqualsIfExists"
      variable = "s3:x-amz-server-side-encryption"
      values = [
        var.encryption_algorithm,
      ]
    }
  }

  // Deny replication if the KMS key ID for the replicated object does not match the expected one
  dynamic "statement" {
    for_each = local.uses_customer_managed_kms ? [1] : []

    content {
      sid    = "DenyIncorrectReplicaKmsKeyId"
      effect = "Deny"
      actions = [
        "s3:ReplicateObject",
      ]
      resources = [
        "${aws_s3_bucket.this.arn}/*",
      ]

      principals {
        type = "*"
        identifiers = [
          "*",
        ]
      }

      condition {
        test     = "StringNotEqualsIfExists"
        variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
        values = [
          local.used_kms_key_arn,
          local.used_kms_key_id,
        ]
      }
    }
  }

  // Deny HTTP (require HTTPS)
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"
    principals {
      type = "*"
      identifiers = [
        "*"
      ]
    }
    actions = [
      "s3:*"
    ]
    resources = [
      aws_s3_bucket.this.arn,
      "${aws_s3_bucket.this.arn}/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values = [
        false
      ]
    }
  }

  dynamic "statement" {
    for_each = var.enable_shield_drt_access ? [null] : []
    content {
      sid    = "AWSDDoSResponseTeamAccessS3Bucket"
      effect = "Allow"
      principals {
        type = "Service"
        identifiers = [
          "drt.shield.amazonaws.com"
        ]
      }
      actions = [
        "s3:GetBucketLocation",
        "s3:GetObject",
        "s3:ListBucket",
      ]
      resources = [
        aws_s3_bucket.this.arn,
        "${aws_s3_bucket.this.arn}/*"
      ]
    }
  }
}

// Set the policy on the bucket
resource "aws_s3_bucket_policy" "this" {
  // Don't apply the policy until all other configuration is complete
  depends_on = [
    aws_s3_bucket_server_side_encryption_configuration.this,
    aws_s3_bucket_public_access_block.this,
    aws_s3_bucket_ownership_controls.this,
  ]
  region = local.region
  bucket = aws_s3_bucket.this.id
  policy = data.aws_iam_policy_document.this.json
}

resource "aws_s3_bucket_cors_configuration" "this" {
  count  = length(var.cors_rules) > 0 ? 1 : 0
  region = local.region
  bucket = aws_s3_bucket.this.id
  dynamic "cors_rule" {
    for_each = var.cors_rules
    content {
      allowed_headers = cors_rule.value.allowed_headers
      allowed_methods = cors_rule.value.allowed_methods
      allowed_origins = cors_rule.value.allowed_origins
      expose_headers  = cors_rule.value.expose_headers
      id              = cors_rule.value.id
      max_age_seconds = cors_rule.value.max_age_seconds
    }
  }
}

// Enable acceleration if desired. We do it this way (only create the resource
// if acceleration is enabled) because some regions don't support transfer
// acceleration, even if we try to set it to "Suspended".
resource "aws_s3_bucket_accelerate_configuration" "this" {
  count  = var.enable_transfer_acceleration ? 1 : 0
  region = local.region
  bucket = aws_s3_bucket.this.id
  status = "Enabled"
}
