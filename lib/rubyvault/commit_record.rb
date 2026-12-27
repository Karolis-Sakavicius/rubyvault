require 'openssl'
require_relative 'vault_file'
require_relative 'chain'
require_relative 'errors'

module RubyVault
  # Bytes 2024-2047: the chain head (16 bytes) and the committed length (8 bytes, Q<). They're
  # always written together, in one write, so the head never describes a different set of
  # blocks than the length does.
  #
  # Unlike the other parts of the vault, this isn't a dirty record that waits for
  # commit_changes!: writing it *is* the commit that makes a file block part of the vault, so
  # append! writes immediately, right after the block itself was written and synced.
  # commit_changes! only writes the first record of a new vault.
  class CommitRecord
    HEADER_SIZE = VaultFile::SECTION_BOUNDARIES[:file_blocks][:start]

    attr_reader :committed_length

    def inspect
      "#<CommitRecord committed_length=#{@committed_length}>"
    end

    # origin: H(0) of a new vault's chain - the seal, or Chain::ORIGIN for an unsealed vault.
    # Ignored for an existing vault, whose head is read from the file.
    def initialize(vault_file, origin: Chain::ORIGIN)
      @vault_file = vault_file

      if new_vault?
        @chain_head = origin
        @committed_length = 0
      else
        @chain_head = @vault_file.read_from(:chain_head, Chain::SIZE)
        @committed_length = @vault_file.read_uint64_t_from_section(:committed_length)
      end
    end

    def commit_changes!
      write!(@chain_head, @committed_length) if new_vault?
    end

    # Makes block (already written and synced) part of the vault: wraps the chain head with the
    # block's chain key and moves the committed length past the block.
    def append!(block)
      new_chain = Chain.wrap(block.chain_key, @chain_head)

      write!(new_chain, block.offset + block.size)
    end

    # Unwraps the chain head through blocks (the saved blocks, in vault order), newest first,
    # and compares the result with origin. Needs the private key. Returns [result, block]:
    #   [:intact, nil]          - no saved block was removed, reordered or replaced
    #   [:tampered, nil]        - the head doesn't unwrap to origin
    #   [:unverifiable, block]  - block's padlocked K can't be read, so the check stops there
    def check(blocks, origin: Chain::ORIGIN)
      head = @chain_head

      blocks.reverse_each do |block|
        begin
          chain_key = block.chain_key
        rescue IntegrityError
          return [:unverifiable, block]
        end

        head = Chain.unwrap(chain_key, head)
      end

      [OpenSSL.fixed_length_secure_compare(head, origin) ? :intact : :tampered, nil]
    end

    private

    # The header (and with it the record) hasn't been written yet.
    def new_vault?
      @vault_file.size < HEADER_SIZE
    end

    def write!(chain_head, committed_length)
      @vault_file.write_to(:commit_record, chain_head + [committed_length].pack('Q<'))
      @vault_file.sync
      @chain_head = chain_head
      @committed_length = committed_length
    end
  end
end
