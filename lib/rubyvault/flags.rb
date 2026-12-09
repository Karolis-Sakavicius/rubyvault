# Flags (MSB first):
# Bits 0-7: unused
require_relative 'errors'

module RubyVault
  class Flags
    def initialize(vault_file, _flags)
      @vault_file = vault_file
    end

    def commit_changes!
      @vault_file.write_to(:flags, "\x00")
    end
  end
end
