require 'openssl'
require_relative 'chain'
require_relative 'errors'

module RubyVault
  # The owner's seal: H(0) of a sealed vault's chain, computed from the private key and the
  # vault's ID, so nothing extra has to be stored or kept.
  #
  #   seal_key = HKDF-SHA256(d, info: "rubyvault v4 seal")   # d: the RSA private exponent
  #   seal     = HMAC-SHA256(seal_key, vault_id)[0, 16]
  #
  # d is the same however the key is stored (PKCS#1 or PKCS#8, with or without a passphrase).
  # Without the private key, nobody can compute the seal, so nobody can build a vault whose
  # chain unwraps to it.
  module Seal
    def self.origin(rsa_pem, vault_id)
      raise NoPrivateKey, "The seal can only be computed with the private key." unless rsa_pem.private?

      seal_key = OpenSSL::KDF.hkdf(rsa_pem.d.to_s(2), salt: "", info: "rubyvault v4 seal", length: 32, hash: "SHA256")
      OpenSSL::HMAC.digest("SHA256", seal_key, vault_id).byteslice(0, Chain::SIZE)
    end
  end
end
