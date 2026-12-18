terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "alert_email" {
  type = string
}

variable "key_max_age_days" {
  type    = number
  default = 90
}

variable "cpu_threshold" {
  type    = number
  default = 5
}

variable "schedule" {
  type    = string
  default = "rate(1 day)"
}

# ---------- Storage and notifications ----------

resource "aws_dynamodb_table" "findings" {
  name           = "watchdog-findings"
  billing_mode   = "PROVISIONED" # 5/5 capacity stays inside the free tier
  read_capacity  = 5
  write_capacity = 5
  hash_key       = "scan_id"
  range_key      = "finding_id"

  attribute {
    name = "scan_id"
    type = "S"
  }
  attribute {
    name = "finding_id"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}

resource "aws_sns_topic" "alerts" {
  name = "watchdog-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "random_password" "dashboard_token" {
  length  = 24
  special = false
}

# ---------- Package the Python code ----------

data "archive_file" "scanner" {
  type        = "zip"
  source_file = "${path.module}/../lambda/scanner.py"
  output_path = "${path.module}/scanner.zip"
}

data "archive_file" "dashboard" {
  type        = "zip"
  source_file = "${path.module}/../lambda/dashboard.py"
  output_path = "${path.module}/dashboard.zip"
}

# ---------- IAM (least privilege) ----------

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "scanner" {
  name               = "watchdog-scanner-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "scanner_logs" {
  role       = aws_iam_role.scanner.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "scanner" {
  statement {
    sid = "ReadOnlyScans"
    actions = [
      "ec2:DescribeInstances",
      "ec2:DescribeVolumes",
      "cloudwatch:GetMetricStatistics",
      "s3:ListAllMyBuckets",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketPolicyStatus",
      "iam:ListUsers",
      "iam:ListAccessKeys",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "WriteFindings"
    actions   = ["dynamodb:PutItem", "dynamodb:BatchWriteItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_iam_role_policy" "scanner" {
  name   = "scanner-permissions"
  role   = aws_iam_role.scanner.id
  policy = data.aws_iam_policy_document.scanner.json
}

resource "aws_iam_role" "dashboard" {
  name               = "watchdog-dashboard-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "dashboard_logs" {
  role       = aws_iam_role.dashboard.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "dashboard" {
  statement {
    actions   = ["dynamodb:Scan"]
    resources = [aws_dynamodb_table.findings.arn]
  }
}

resource "aws_iam_role_policy" "dashboard" {
  name   = "dashboard-permissions"
  role   = aws_iam_role.dashboard.id
  policy = data.aws_iam_policy_document.dashboard.json
}

# ---------- Lambda functions ----------

resource "aws_lambda_function" "scanner" {
  function_name    = "watchdog-scanner"
  role             = aws_iam_role.scanner.arn
  runtime          = "python3.12"
  handler          = "scanner.lambda_handler"
  filename         = data.archive_file.scanner.output_path
  source_code_hash = data.archive_file.scanner.output_base64sha256
  timeout          = 60
  memory_size      = 128

  environment {
    variables = {
      TABLE_NAME       = aws_dynamodb_table.findings.name
      TOPIC_ARN        = aws_sns_topic.alerts.arn
      CPU_THRESHOLD    = tostring(var.cpu_threshold)
      KEY_MAX_AGE_DAYS = tostring(var.key_max_age_days)
    }
  }
}

resource "aws_lambda_function" "dashboard" {
  function_name    = "watchdog-dashboard"
  role             = aws_iam_role.dashboard.arn
  runtime          = "python3.12"
  handler          = "dashboard.lambda_handler"
  filename         = data.archive_file.dashboard.output_path
  source_code_hash = data.archive_file.dashboard.output_base64sha256
  timeout          = 10
  memory_size      = 128

  environment {
    variables = {
      TABLE_NAME      = aws_dynamodb_table.findings.name
      DASHBOARD_TOKEN = random_password.dashboard_token.result
    }
  }
}

# ---------- Schedule (EventBridge) ----------

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "watchdog-schedule"
  schedule_expression = var.schedule
}

resource "aws_cloudwatch_event_target" "scanner" {
  rule      = aws_cloudwatch_event_rule.schedule.name
  target_id = "scanner"
  arn       = aws_lambda_function.scanner.arn
}

resource "aws_lambda_permission" "eventbridge" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.schedule.arn
}

# ---------- Dashboard URL ----------
# Since October 2025, a public function URL needs BOTH permissions below.

resource "aws_lambda_function_url" "dashboard" {
  function_name      = aws_lambda_function.dashboard.function_name
  authorization_type = "NONE"
}

resource "aws_lambda_permission" "url_invoke_url" {
  statement_id           = "AllowPublicUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.dashboard.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_invoke_function" {
  statement_id  = "AllowPublicInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.dashboard.function_name
  principal     = "*"
}

output "dashboard_url" {
  value     = "${aws_lambda_function_url.dashboard.function_url}?token=${random_password.dashboard_token.result}"
  sensitive = true
}

output "scanner_function_name" {
  value = aws_lambda_function.scanner.function_name
}
