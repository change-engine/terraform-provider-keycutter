output "signing_private_jwk" {
  sensitive = true
  value     = jsonencode(merge(provider::keycutter::private_jwk(local.signing_key), { alg = "EdDSA" }))
}
