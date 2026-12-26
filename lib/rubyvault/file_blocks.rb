require_relative 'vault_file'
require_relative 'file_block'
require_relative 'errors'

module RubyVault
  class FileBlocks
    FILE_BLOCKS_START = VaultFile::SECTION_BOUNDARIES[:file_blocks][:start]

    attr_reader :files

    def inspect
      "#<FileBlocks files=#{@files.size}#{' pending' if changes_pending?}>"
    end

    # committed_length: bytes of file blocks that belong to the vault (from the CommitRecord).
    def initialize(vault_file, rsa_pem, committed_length:)
      @vault_file = vault_file
      @rsa_pem = rsa_pem
      @committed_length = committed_length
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

    def uncommitted_bytes
      [@vault_file.size - FILE_BLOCKS_START - @committed_length, 0].max
    end

    # Writes and syncs each new block, then yields it: the caller makes it part of the vault
    # (CommitRecord#append!). The order is what makes saves crash-safe:
    #   1. write the block, 2. sync, 3. yield - the commit record is written and synced.
    # If the process dies before step 3, the block is just an uncommitted tail that the
    # next save throws away - the vault itself is never in a broken state.
    def commit_changes!
      raise ArgumentError, "a block is needed to commit the written file blocks" unless block_given?

      discard_uncommitted_tail

      @files.select(&:changes_pending?).each do |block|
        block.commit_changes!
        @vault_file.sync
        yield block
        @committed_length = block.offset + block.size
      end

      true
    end

    private

    def read_files
      available = [@vault_file.size - FILE_BLOCKS_START, 0].max

      if @committed_length > available
        raise TruncatedBlock, "Vault is missing #{@committed_length - available} bytes of committed data"
      end

      pos = 0

      while pos < @committed_length
        block = FileBlock.new(
          vault_file: @vault_file,
          rsa_pem: @rsa_pem,
          offset: pos
        )

        raise TruncatedBlock if pos + block.size > @committed_length

        @files << block
        pos += block.size
      end

      @pointer = pos
    end

    def discard_uncommitted_tail
      committed_end = FILE_BLOCKS_START + @committed_length
      @vault_file.truncate(committed_end) if @vault_file.size > committed_end
    end
  end
end
