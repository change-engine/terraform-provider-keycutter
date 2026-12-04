resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_bytes" "db_salt" {
  length = 16
}

output "rolpassword" {
  sensitive = true
  # For ALTER ROLE ... PASSWORD '<this>': PostgreSQL stores it as it is.
  value = provider::keycutter::scram_sha256(random_password.db.result, random_bytes.db_salt.base64, 4096)
}
