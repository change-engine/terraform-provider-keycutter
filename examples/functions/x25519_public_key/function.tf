resource "random_bytes" "box" {
  length = 32
}

locals {
  # The same pair sodium_key_pair gives: the secret key is the random bytes themselves.
  box_secret_key = random_bytes.box.base64
  box_public_key = provider::keycutter::x25519_public_key(random_bytes.box.base64)
}
