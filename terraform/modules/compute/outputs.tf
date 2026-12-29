output "instance_id" {
  value = aws_instance.lab_target.id
}

output "private_ip" {
  value = aws_instance.lab_target.private_ip
}
