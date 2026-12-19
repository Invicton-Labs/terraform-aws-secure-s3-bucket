data "aws_region" "current" {}
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  region                 = var.region == null ? data.aws_region.current.region : var.region
  bucket_arn_placeholder = "{BUCKET_ARN}"
  cloudtrail_arns = [
    for cloudtrail in var.cloudtrails :
    "arn:${cloudtrail.partition != null ? cloudtrail.partition : data.aws_partition.current.partition}:cloudtrail:${cloudtrail.region != null ? cloudtrail.region : local.region}:${cloudtrail.account_id != null ? cloudtrail.account_id : data.aws_caller_identity.current.account_id}:trail/${cloudtrail.name}"
  ]
}
