data "aws_region" "current" {}
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  non_kms_encryption_algorithms = ["AES256"]
  region                        = var.region == null ? data.aws_region.current.region : var.region
  bucket_arn_placeholder        = "{BUCKET_ARN}"
  cloudtrails = [
    for cloudtrail in var.cloudtrails :
    merge(cloudtrail, {
      // A unique ID
      id = "${cloudtrail.partition != null ? cloudtrail.partition : data.aws_partition.current.partition}-${cloudtrail.region != null ? cloudtrail.region : local.region}-${cloudtrail.account_id != null ? cloudtrail.account_id : data.aws_caller_identity.current.account_id}-${cloudtrail.name}"

      // The precomputed ARN
      arn = "arn:${cloudtrail.partition != null ? cloudtrail.partition : data.aws_partition.current.partition}:cloudtrail:${cloudtrail.region != null ? cloudtrail.region : local.region}:${cloudtrail.account_id != null ? cloudtrail.account_id : data.aws_caller_identity.current.account_id}:trail/${cloudtrail.name}"
    })
  ]
  cloudtrail_arns = [
    for cloudtrail in local.cloudtrails :
    cloudtrail.arn
  ]
}
