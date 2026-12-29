# Only the instance role for SSM Session Manager.
# CI roles live in terraform/bootstrap, scenario identities in environments/lab.

resource "aws_iam_role" "ssm_ec2" {
  name = "${var.name_prefix}-ssm-ec2-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.ssm_ec2.name
  policy_arn = "arn:${var.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ssm_ec2" {
  name = "${var.name_prefix}-ssm-ec2-profile"
  role = aws_iam_role.ssm_ec2.name
}
