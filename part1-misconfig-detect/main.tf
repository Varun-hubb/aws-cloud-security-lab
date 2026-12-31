# Part 1: Misconfigure, detect, fix
#
#   terraform apply                  -> deliberately INSECURE setup (secure = false)
#   terraform apply -var secure=true -> the same resources, FIXED in code
#
# Lab account only. Nothing here holds real data.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project = "aws-cloud-security-lab"
      Part    = "1-misconfig-detect"
    }
  }
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "secure" {
  type        = bool
  default     = false
  description = "false = deliberately insecure, true = fixed"
}

resource "random_id" "suffix" {
  byte_length = 3
}

data "aws_vpc" "default" {
  default = true
}

# ---------------------------------------------------------------------------
# 1. S3 bucket with "customer" data
#    Insecure: public access block off + bucket policy allowing anyone to read
#    Fixed:    all four public access block settings on, no public policy,
#              versioning enabled
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "data" {
  bucket        = "lab-data-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = var.secure
  ignore_public_acls      = var.secure
  block_public_policy     = var.secure
  restrict_public_buckets = var.secure
}

resource "aws_s3_bucket_policy" "public_read" {
  count  = var.secure ? 0 : 1
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "INSECUREPublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.data.arn}/*"
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.data]
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = var.secure ? "Enabled" : "Disabled"
  }
}

resource "aws_s3_object" "customers" {
  bucket       = aws_s3_bucket.data.id
  key          = "customers.csv"
  content_type = "text/csv"
  content      = "id,name,email\n1,Test User One,test1@example.com\n2,Test User Two,test2@example.com\n"
}

# ---------------------------------------------------------------------------
# 2. Security group
#    Insecure: SSH (22) and RDP (3389) open to the whole internet
#    Fixed:    no inbound rules (admin access through SSM Session Manager)
# ---------------------------------------------------------------------------
resource "aws_security_group" "web" {
  name        = "lab-web-sg"
  description = "Part 1 lab security group"
  vpc_id      = data.aws_vpc.default.id

  dynamic "ingress" {
    for_each = var.secure ? [] : [22, 3389]
    content {
      description = "INSECURE: open to the internet"
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---------------------------------------------------------------------------
# 3. IAM role for an application
#    Insecure: Action "*" on Resource "*" (full admin)
#    Fixed:    least privilege, read-only on its own bucket
# ---------------------------------------------------------------------------
resource "aws_iam_role" "app" {
  name = "lab-app-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

locals {
  admin_policy = {
    Version = "2012-10-17"
    Statement = [{
      Sid      = "INSECUREFullAdmin"
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  }

  least_privilege_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadOwnBucketObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${aws_s3_bucket.data.arn}/*"
      },
      {
        Sid      = "ListOwnBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = aws_s3_bucket.data.arn
      }
    ]
  }
}

resource "aws_iam_role_policy" "app" {
  name   = "lab-app-policy"
  role   = aws_iam_role.app.id
  policy = var.secure ? jsonencode(local.least_privilege_policy) : jsonencode(local.admin_policy)
}

# ---------------------------------------------------------------------------
# 4. Account-level settings (only turned on in the fixed version)
# ---------------------------------------------------------------------------
resource "aws_iam_account_password_policy" "strict" {
  count                          = var.secure ? 1 : 0
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = var.secure
}

# ---------------------------------------------------------------------------
output "bucket_name" {
  value = aws_s3_bucket.data.id
}

output "public_object_url" {
  description = "Try opening this. Insecure: anyone can read it. Fixed: Access Denied."
  value       = "https://${aws_s3_bucket.data.bucket_regional_domain_name}/customers.csv"
}

output "security_group_id" {
  value = aws_security_group.web.id
}

output "mode" {
  value = var.secure ? "FIXED" : "INSECURE"
}
