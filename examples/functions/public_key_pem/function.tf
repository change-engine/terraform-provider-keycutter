output "signing_public_key" {
  # Anything cut from random_bytes is sensitive; a public key is safe to show.
  value = nonsensitive(provider::keycutter::public_key_pem(local.signing_key))
}
