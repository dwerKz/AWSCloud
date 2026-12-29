output "sns_alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "remediation_lambda_arn" {
  value = var.enable_auto_remediation ? aws_lambda_function.remediation[0].arn : null
}

output "remediation_dlq_arn" {
  value = var.enable_auto_remediation ? aws_sqs_queue.remediation_dlq[0].arn : null
}

output "eventbridge_rule_arns" {
  value = { for k, r in aws_cloudwatch_event_rule.detections : k => r.arn }
}
