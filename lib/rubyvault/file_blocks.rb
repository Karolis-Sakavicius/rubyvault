require_relative 'file_block.rb'
require_relative 'errors'

module RubyVault
  class FileBlocks
    attr_reader :files

    def inspect
      "#<FileBlocks files=#{@files.size}#{' pending' if changes_pending?}>"
    end

    def initialize(vault_file, rsa_pem)
      @vault_file = vault_file
      @rsa_pem = rsa_pem
      @files = []

      read_files
    end

    def add(filename, name: nil, mtime: nil)
      new_block = FileBlock.build(
        vault_file: @vault_file,
        rsa_pem: @rsa_pem,
        offset: @pointer,
        filename: filename,
        name: name,
        mtime: mtime
      )
      @files << new_block
      @pointer += new_block.size

      new_block
    end

    def <<(filename)
      add(filename)

      self
    end

    def changes_pending?
      @files.any?(&:changes_pending?)
    end

    def commit_changes!
      @files.each do |file|
        file.commit_changes!
      end

      true
    end

    private

    def read_files
      pos = 0
      end_pos = @vault_file.size - VaultFile::SECTION_BOUNDARIES[:file_blocks][:start]

      while pos < end_pos
        block = FileBlock.new(
          vault_file: @vault_file,
          rsa_pem: @rsa_pem,
          offset: pos
        )

        raise TruncatedBlock if pos + block.size > end_pos

        @files << block
        pos += block.size
      end

      @pointer = pos
    end
  end
end
