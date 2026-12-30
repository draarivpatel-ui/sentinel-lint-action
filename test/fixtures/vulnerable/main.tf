resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "cache"
  engine               = "redis"
}

resource "aws_memorydb_cluster" "cache" {
  tls_enabled = false
}

resource "aws_lb_listener" "public" {
  port     = 80
  protocol = "HTTP"
}
