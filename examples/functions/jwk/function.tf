locals {
  signing_jwk = provider::keycutter::jwk(local.signing_key)
}

output "jwks" {
  value = nonsensitive(jsonencode({
    keys = [merge(local.signing_jwk, { alg = "EdDSA", use = "sig" })]
  }))
}
