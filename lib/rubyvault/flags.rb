# Flags byte (header byte 5), covered by the metadata tag:
# bits 0-7: reserved, 0
require_relative 'errors'

module RubyVault
  class Flags
    def initialize(vault_file, _flags)
      @vault_file = vault_file
      @dirty = @vault_file.empty?
    end

    def changes_pending?
      @dirty
    end

    # Only written when the vault is created: the byte is covered by the metadata tag, so a save
    # with only the public key must never touch it.
    def commit_changes!
      return unless changes_pending?

      @vault_file.write_uint8_t_to_section(:flags, 0)
      @dirty = false
    end
  end
end
