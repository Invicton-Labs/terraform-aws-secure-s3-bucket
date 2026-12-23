variable "region" {
  description = "The region to deploy the bucket in. If `null`, the provider's region will be used."
  type        = string
  default     = null
  nullable    = true
}

variable "name" {
  description = "The name to use for the bucket."
  type        = string
  nullable    = false
}

variable "versioned" {
  description = "Whether the bucket should be versioned."
  type        = bool
  nullable    = false
}

variable "mfa_delete_enabled" {
  description = "Whether MFA Delete should be enabled."
  type        = bool
  default     = false
  nullable    = false
}

variable "mfa_delete_serial_number" {
  description = "The serial number of the MFA device to use for MFA delete."
  type        = string
  default     = null
  nullable    = true
}

variable "mfa_delete_token_code" {
  description = "The token code currently showing on the MFA device to use for MFA delete."
  type        = string
  default     = null
  nullable    = true
  sensitive   = true
}

variable "bucket_policy_json_documents" {
  description = "A list of JSON-encoded policy documents to apply to the bucket. The placeholder \"{BUCKET_ARN}\" can be used to reference the ARN of the bucket the policy is being applied to."
  type        = list(string)
  default     = []
  nullable    = false
}

variable "allow_sse_c" {
  description = "Explicitly allow server-side encryption with customer managed keys (SSE-C), which is disabled by default."
  type        = bool
  default     = false
  nullable    = false
  validation {
    condition     = !var.allow_sse_c ? true : var.encryption_algorithm == "AES256"
    error_message = "SSE-C can only be allowed if the encryption algorithm is AES256."
  }
}

variable "encryption_algorithm" {
  description = "The server-side encryption algorithm to use for this bucket."
  type        = string
  default     = "AES256"
  nullable    = false
  // We don't explicitly validate the options because we want this to be extensible if new options are added by AWS.
}

variable "kms_key_arn" {
  description = "The ARN of the KMS key to use for this bucket. If not provided, AES256 encryption will be enforced instead."
  type        = string
  default     = null
  nullable    = true
  validation {
    condition     = var.kms_key_arn == null ? true : var.encryption_algorithm != "AES256"
    error_message = "You cannot provide a KMS key ARN if the `AES256` encryption algorithm is being used."
  }
  validation {
    condition = var.kms_key_arn == null ? true : can(regex(
      "^arn:${data.aws_partition.current.partition}:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$",
      var.kms_key_arn
    ))
    error_message = "kms_key_arn must be a full KMS key ARN, not a key ID or alias."
  }
}

module "kms_key_arn_provided" {
  source  = "Invicton-Labs/input-provided/null"
  version = ">=v0.2.0"
  input   = var.kms_key_arn
}

variable "create_new_kms_key" {
  description = "Whether to create a new KMS key for use with this bucket."
  type        = bool
  default     = false
  nullable    = false
  validation {
    condition     = !var.create_new_kms_key ? true : var.encryption_algorithm != "AES256"
    error_message = "You cannot create a new KMS key if the `AES256` encryption algorithm is being used."
  }
  validation {
    condition     = !var.create_new_kms_key ? true : !module.kms_key_arn_provided.provided
    error_message = "You cannot create a new KMS key if a KMS key ARN is already provided."
  }
}

variable "create_replica_kms_key" {
  description = "Whether to create a replica key, using `kms_key_arn` as the source key."
  type        = bool
  default     = false
  nullable    = false
  validation {
    condition     = !var.create_replica_kms_key ? true : var.encryption_algorithm != "AES256"
    error_message = "You cannot create a replica KMS key if the `AES256` encryption algorithm is being used."
  }
  validation {
    condition     = !var.create_replica_kms_key ? true : module.kms_key_arn_provided.provided
    error_message = "You cannot create a replica KMS key if `kms_key_arn` is not provided."
  }
  validation {
    condition     = !var.create_replica_kms_key ? true : !var.create_new_kms_key_b
    error_message = "You cannot create a replica KMS key if a new KMS key for bucket B is being created."
  }
}

variable "kms_key_policy_json_documents" {
  description = "A list of JSON-encoded policy documents to apply to the KMS key, if one should be created."
  type        = list(string)
  default     = []
  nullable    = false
}

variable "enable_transfer_acceleration" {
  description = "Whether to enable transfer acceleration for this bucket."
  type        = bool
  default     = false
  nullable    = false
}

variable "block_public_acls" {
  description = "The `block_public_acls` value of an `aws_s3_bucket_public_access_block` resource that is applied to this bucket."
  type        = bool
  default     = true
  nullable    = false
}

variable "block_public_policy" {
  description = "The `block_public_policy` value of an `aws_s3_bucket_public_access_block` resource that is applied to this bucket."
  type        = bool
  default     = true
  nullable    = false
}

variable "ignore_public_acls" {
  description = "The `ignore_public_acls` value of an `aws_s3_bucket_public_access_block` resource that is applied to this bucket."
  type        = bool
  default     = true
  nullable    = false
}

variable "restrict_public_buckets" {
  description = "The `restrict_public_buckets` value of an `aws_s3_bucket_public_access_block` resource that is applied to this bucket."
  type        = bool
  default     = true
  nullable    = false
}

variable "object_ownership" {
  description = "The `rule.object_ownership` value of an `aws_s3_bucket_ownership_controls` resource that is applied to this bucket."
  type        = string
  default     = "BucketOwnerEnforced"
  nullable    = false
}

variable "use_reserved_namespace" {
  description = "If `true`, a suffix will be appended to the bucket name to use the account reserved namespace (https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html#account-regional-gp-buckets)."
  type        = bool
  default     = true
  nullable    = false
}

variable "append_region_suffix" {
  description = "If `true`, a suffix in the form of `-{region_name}` will be appended to the bucket name. This is convenient if you're creating buckets in multiple regions and don't want to manually specify the region name in each one for uniqueness. Conflicts with `use_reserved_namespace`."
  type        = bool
  default     = false
  nullable    = false
  validation {
    condition     = !(var.append_region_suffix && var.use_reserved_namespace)
    error_message = "Cannot set both `append_region_suffix` and `use_reserved_namespace` to `true`."
  }
}

variable "object_lock_config" {
  description = "Configuration for an Object Lock on this bucket. If not provided, Object Lock will not be enabled."
  type = object({
    default_retention = object({
      mode  = string
      days  = optional(number)
      years = optional(number)
      default_event_hold = optional(object({
        days  = optional(number)
        years = optional(number)
      }))
    })
  })
  default  = null
  nullable = true

  // Ensure versioning is enabled if object lock is configured
  validation {
    condition     = var.object_lock_config == null ? true : var.versioned
    error_message = "Object Lock cannot be enabled if versioning is not enabled."
  }

  // Ensure that exactly one of days or years is specified for default retention.
  validation {
    condition = var.object_lock_config == null ? true : (
      (var.object_lock_config.default_retention.days != null || var.object_lock_config.default_retention.years != null) && !(var.object_lock_config.default_retention.days != null && var.object_lock_config.default_retention.years != null)
    )
    error_message = "If `object_lock_config` is provided, exactly one of `default_retention.days` or `default_retention.years` must be provided."
  }

  // Ensure that exactly one of days or years is specified for the default event hold.
  validation {
    condition = var.object_lock_config == null ? true : var.object_lock_config.default_retention.default_event_hold == null ? true : (
      (var.object_lock_config.default_retention.default_event_hold.days != null || var.object_lock_config.default_retention.default_event_hold.years != null) && !(var.object_lock_config.default_retention.default_event_hold.days != null && var.object_lock_config.default_retention.default_event_hold.years != null)
    )
    error_message = "If `object_lock_config.default_retention.default_event_hold` is provided, exactly one of `default_event_hold.days` or `default_event_hold.years` must be provided."
  }
}

variable "force_destroy" {
  description = "A boolean that indicates all objects (including any locked objects) should be deleted from the bucket so that the bucket can be destroyed without error."
  type        = bool
  default     = false
  nullable    = false
}

variable "cloudtrails" {
  description = "The CloudTrail trails that should be permitted to write to this bucket. Only relevant if KMS encryption is used."
  type = list(object({
    name       = string
    region     = optional(string)
    account_id = optional(string)
    partition  = optional(string)
    s3_prefix  = optional(string)
  }))
  default  = []
  nullable = false
  validation {
    condition     = length(var.cloudtrails) == 0 || var.encryption_algorithm == "AES256" || module.kms_key_arn_provided.provided || var.create_new_kms_key || var.create_replica_kms_key
    error_message = "Cloudtrails cannot be specified if SSE-KMS is used with an AWS-managed key. `kms_key_arn`, `create_new_kms_key`, or `create_replica_kms_key` must be specified."
  }
}

// TODO: remove
# variable "force_allow_cloudtrail_digest" {
#   description = "Whether to allow AES256 (AWS-managed key) encryption for paths checked by CloudTrail digest writers. Even when a bucket and a CloudTrail are both set to use KMS encryption, digests are still written using AWS-managed key AES256 encryption. This variable only has an effect when the `kms_key_id` variable is provided and not `null`."
#   type        = bool
#   default     = false
#   nullable    = false
# }

variable "enable_shield_drt_access" {
  description = "Whether to add a policy for Shield Advanced DRT access. If the `aws_shield_drt_access_log_bucket_association` resource is used for this bucket, it will modify the bucket policy. This variable causes the same policy to be added, preventing them from conflicting."
  type        = bool
  default     = false
  nullable    = false
}

variable "cors_rules" {
  description = "A list of CORS rules to apply to the S3 bucket."
  type = list(object({
    allowed_headers = optional(list(string))
    allowed_methods = list(string)
    allowed_origins = list(string)
    expose_headers  = optional(list(string))
    id              = optional(string)
    max_age_seconds = optional(number)
  }))
  nullable = false
  default  = []
}

variable "tags_s3_bucket" {
  description = "A map of tags to apply to the S3 bucket."
  type        = map(string)
  nullable    = true
  default     = null
}
