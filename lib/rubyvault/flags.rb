# Flags byte (header byte 5), covered by the metadata tag:
# bit 0 (0x01): sealed - the chain head starts at the owner's seal (see Seal) instead of zeros
# bits 1-7: reserved, 0
require_relative 'errors'

module RubyVault
  class Flags
    SEALED = 0x01

    def initialize(vault_file, _flags)
      @vault_file = vault_file

      if @vault_file.empty?
        # New vaults can only be created with the private key, so they're always sealed.
        @value = SEALED
        @dirty = true
      else
        @value = @vault_file.read_uint8_t_from_section(:flags)
        @dirty = false
      end
    end

    def sealed?
      @value & SEALED != 0
    end

    def changes_pending?
      @dirty
    end

    # Only written when the vault is created: the byte is covered by the metadata tag, so a save
    # with only the public key must never touch it.
    def commit_changes!
      return unless changes_pending?

      @vault_file.write_uint8_t_to_section(:flags, @value)
      @dirty = false
    end
  end
end
