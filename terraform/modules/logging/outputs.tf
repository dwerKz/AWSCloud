output "cloudtrail_bucket_name" {
  value = aws_s3_bucket.cloudtrail.id
}

output "config_bucket_name" {
  value = aws_s3_bucket.config.id
}

output "cloudtrail_log_group_name" {
  value = aws_cloudwatch_log_group.cloudtrail.name
}

output "cloudtrail_trail_name" {
  value = aws_cloudtrail.lab.name
}

output "cloudtrail_trail_arn" {
  value = aws_cloudtrail.lab.arn
}

output "config_bucket_arn" {
  value = aws_s3_bucket.config.arn
}
