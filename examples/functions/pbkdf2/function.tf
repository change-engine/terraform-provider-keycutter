resource "random_password" "token" {
  length  = 32
  special = false
}

resource "random_bytes" "token_salt" {
  length = 16
}

output "token_hash" {
  sensitive = true
  value = provider::keycutter::pbkdf2(
    random_password.token.result,
    random_bytes.token_salt.base64,
    100000,
    "v01{{printf \"%s\" .Salt}}{{bin 3 .Iterations}}{{printf \"%s\" .Key}}",
  )
}
