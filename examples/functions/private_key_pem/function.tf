resource "random_bytes" "signing" {
  length = 32 # 48 for "p384"
}

locals {
  signing_key = provider::keycutter::private_key_pem("ed25519", random_bytes.signing.base64)
}
