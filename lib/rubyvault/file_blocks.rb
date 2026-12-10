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

    def uncommitted_bytes
      [@vault_file.size - FILE_BLOCKS_START - @committed_length, 0].max
    end

    # Each block becomes part of the vault only once the committed length is moved past it:
    #   1. write the block, 2. sync, 3. write the new committed length, 4. sync.
    # If the process dies before step 3, the block is just an uncommitted tail that the
    # next save throws away - the vault itself is never in a broken state.
    def commit_changes!
      discard_uncommitted_tail

      @files.select(&:changes_pending?).each do |block|
        block.commit_changes!
        @vault_file.sync
        write_committed_length(block.offset + block.size)
      end

      write_committed_length(@committed_length) if @vault_file.size < FILE_BLOCKS_START

      true
    end

    private

    def read_files
      @committed_length = read_committed_length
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

    def read_committed_length
      return 0 if @vault_file.size < FILE_BLOCKS_START # new vault, marker not written yet

      @vault_file.read_uint64_t_from_section(:committed_length)
    end

    def write_committed_length(length)
      @vault_file.write_uint64_t_to_section(:committed_length, length)
      @vault_file.sync
      @committed_length = length
    end

    def discard_uncommitted_tail
      committed_end = FILE_BLOCKS_START + @committed_length
      @vault_file.truncate(committed_end) if @vault_file.size > committed_end
    end
  end
end
