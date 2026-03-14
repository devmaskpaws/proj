# Vulnerable Terraform configuration for testing
resource "aws_s3_bucket" "data" {
  bucket = "my-public-data-bucket"
  
  # No public access blocking
  bucket_public_access_block {
    block_public_acls = false
    block_public_policy = false
    ignore_public_acls = false
    restrict_public_buckets = false
  }
}

resource "aws_db_instance" "database" {
  identifier = "vulnerable-db"
  engine = "mysql"
  engine_version = "5.6"
  
  # Publicly accessible database
  publicly_accessible = true
  
  # No backup retention
  backup_retention_period = 0
  
  # No deletion protection
  deletion_protection = false
  
  # Hardcoded password
  password = "mypassword123"
}

resource "aws_security_group" "web" {
  name = "vulnerable-web-sg"
  
  ingress {
    from_port = 0
    to_port = 65535
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  
  egress {
    from_port = 0
    to_port = 0
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "web" {
  ami = "ami-0c02fb55956c7d316"
  instance_type = "t2.micro"
  
  # Public IP
  associate_public_ip_address = true
  
  # No termination protection
  disable_api_termination = false
  
  vpc_security_group_ids = [aws_security_group.web.id]
  
  user_data = <<-EOF
    #!/bin/bash
    echo "DB_PASSWORD=secret123" >> /etc/environment
    echo "API_KEY=sk-1234567890" >> /etc/environment
  EOF
}

resource "aws_ebs_volume" "data" {
  size = 100
  type = "gp2"
  
  # No encryption
  encrypted = false
}
