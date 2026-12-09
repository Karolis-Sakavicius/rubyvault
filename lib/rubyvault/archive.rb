require 'openssl'
require_relative './vault_file.rb'
require_relative './metadata.rb'
require_relative './flags.rb'
require_relative './file_blocks.rb'
require_relative 'errors'

module RubyVault
  class Archive
    FORMAT_VERSION = 3

    attr_reader :version, :metadata, :flags

    def initialize(filepath, rsa_pem:, **flags)
      raise NoPrivateKey, "New vault creation requires private key." if !File.exist?(filepath) && !rsa_pem.private?
      raise ArgumentError, "RSA key must be 4096 bits" unless rsa_pem.n.num_bits == 4096

      @rsa_pem = rsa_pem
      @vault_file = VaultFile.new(filepath)

      if @vault_file.empty?
        @version = FORMAT_VERSION
      else
        @version = @vault_file.read_uint8_t_from_section(:version)

        raise UnsupportedVersion, "Vault version #{@version}, expected #{FORMAT_VERSION}" unless @version == FORMAT_VERSION
      end

      @flags = Flags.new(@vault_file, flags)
      @metadata = Metadata.new(@rsa_pem, @vault_file)
      @file_blocks = FileBlocks.new(@vault_file, @rsa_pem)
    rescue
      @vault_file&.close
      raise
    end

    def self.open(filepath, rsa_pem:)
      archive = new(filepath, rsa_pem: rsa_pem)
      return archive unless block_given?

      begin
        yield archive
      ensure
        archive.close
      end
    end

    def add_file(filepath, name: nil, mtime: nil)
      @file_blocks.add(filepath, name: name, mtime: mtime)
    end

    def files
      @file_blocks.files
    end

    def save!
      @vault_file.write_to(:signature, [10, 68, 123, 34].pack('C*')) # vault file signature
      @vault_file.write_uint8_t_to_section(:version, @version) # RubyVault version

      @flags.commit_changes!
      @metadata.commit_changes!
      @file_blocks.commit_changes!

      @vault_file.flush
    end

    def close
      @vault_file.close
    end

    # Default inspect would print every key and decrypted name held by the child objects.
    def inspect
      "#<Archive v#{@version} files=#{files.size}>"
    end
  end
end
