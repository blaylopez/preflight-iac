provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "customer_exports" {
  bucket = "company-public-exports-demo"
  acl    = "public-read"
}

resource "aws_iam_policy" "app_admin" {
  name = "legacy-app-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_security_group" "web_sg" {
  name = "open-ssh-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_nat_gateway" "always_on_nat" {
  allocation_id = "eipalloc-12345678"
  subnet_id     = "subnet-12345678"
}

resource "aws_db_instance" "legacy_db" {
  identifier          = "prod-orders-db"
  engine              = "postgres"
  instance_class      = "db.m5.2xlarge"
  username            = "admin"
  password            = "EXAMPLE_ONLY_CHANGE_ME"
  publicly_accessible = true
  storage_encrypted   = false
  multi_az            = false
}
