require 'openssl'
require_relative 'errors'

module RubyVault
  # Bytes 518-549: SHA-256 of the vault's public key (DER SubjectPublicKeyInfo), covered by the
  # metadata tag. Written when the vault is created, checked every time it's opened, so a wrong
  # key is refused before anything is read or written. Without it, a server holding the wrong
  # public key would keep adding files that the owner can never open, and the chain couldn't be
  # checked past the first of them.
  #
  # The same value as: openssl pkey -pubin -in vault.pub -outform DER | sha256sum
  class KeyFingerprint
    SIZE = 32

    def initialize(vault_file, rsa_pem)
      @vault_file = vault_file

      if @vault_file.empty?
        @fingerprint = OpenSSL::Digest::SHA256.digest(rsa_pem.public_to_der)
        @dirty = true
      else
        @fingerprint = @vault_file.read_from(:key_fingerprint, SIZE)
        @dirty = false

        fingerprint_from_key = OpenSSL::Digest::SHA256.digest(rsa_pem.public_to_der)
        
        raise WrongKey unless OpenSSL.fixed_length_secure_compare(@fingerprint, fingerprint_from_key)
      end
    end

    # "SHA256:" followed by the hex digest, as shown by `rubyvault info`.
    def to_s
      "SHA256:#{@fingerprint.unpack1('H*')}"
    end

    def inspect
      "#<KeyFingerprint #{self}>"
    end

    def changes_pending?
      @dirty
    end

    # Only written when the vault is created, before the metadata tag that covers it.
    def commit_changes!
      return unless changes_pending?

      @vault_file.write_to(:key_fingerprint, @fingerprint)
      @dirty = false
    end
  end
end
