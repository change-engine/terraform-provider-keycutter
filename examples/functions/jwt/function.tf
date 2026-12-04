locals {
  # A fixed window, not timestamp(), so the token only changes when the window rolls over.
  window = floor((provider::time::rfc3339_parse(plantimestamp()).unix - 1577880000) / 86400 / 45)
  iat    = 1577880000 + local.window * 45 * 86400
}

output "token" {
  sensitive = true
  value = provider::keycutter::jwt(
    local.signing_key,
    jsonencode({ role = "anon", iat = local.iat, exp = local.iat + 90 * 86400 }),
    local.signing_jwk.kid,
  )
}
