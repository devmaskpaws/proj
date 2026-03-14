resource "aws_db_instance" "app" {
  allocated_storage    = 10
  engine               = "mysql"
  instance_class       = "db.t3.micro"
  name                 = "appdb"
  username             = "admin"
  password             = "SuperSecret123"
  publicly_accessible  = true
  backup_retention_period = 0
}
