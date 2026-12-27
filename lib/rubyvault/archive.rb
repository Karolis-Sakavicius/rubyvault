require 'openssl'
require_relative 'vault_file'
require_relative 'metadata'
require_relative 'flags'
require_relative 'commit_record'
require_relative 'seal'
require_relative 'file_blocks'
require_relative 'verification_report'
require_relative 'extraction_report'
require_relative 'errors'

module RubyVault
  class Archive
    FORMAT_VERSION = 4

    attr_reader :version, :metadata, :flags

    # lock_timeout: seconds to wait while another Archive has the vault open, then raise
    # LockTimeout. nil (default) waits as long as it takes; 0 gives up immediately.
    def initialize(filepath, rsa_pem:, lock_timeout: nil, **flags)
      raise NoPrivateKey, "New vault creation requires private key." if !File.exist?(filepath) && !rsa_pem.private?
      raise ArgumentError, "RSA key must be 4096 bits" unless rsa_pem.n.num_bits == 4096

      @rsa_pem = rsa_pem
      @vault_file = VaultFile.new(filepath, lock_timeout: lock_timeout)

      new_vault = @vault_file.empty?

      if new_vault
        @version = FORMAT_VERSION
      else
        @version = @vault_file.read_uint8_t_from_section(:version)

        raise UnsupportedVersion, "Vault version #{@version}, expected #{FORMAT_VERSION}" unless @version == FORMAT_VERSION
      end

      @flags = Flags.new(@vault_file, flags)
      @metadata = Metadata.new(@rsa_pem, @vault_file)
      @commit_record = CommitRecord.new(@vault_file, origin: new_vault ? chain_origin : Chain::ORIGIN)
      @file_blocks = FileBlocks.new(@vault_file, @rsa_pem, committed_length: @commit_record.committed_length)
    rescue
      @vault_file&.close
      raise
    end

    def self.open(filepath, rsa_pem:, lock_timeout: nil)
      archive = new(filepath, rsa_pem: rsa_pem, lock_timeout: lock_timeout)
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

    # Checks every saved file's key, name and contents. (The metadata was already checked when
    # the vault was opened.) Damaged files don't stop the check - every file is checked.
    # Then unwraps the chain head to check that no saved file was removed, reordered or replaced.
    # Yields each file with nil or the error found, e.g. for progress output.
    # Returns a VerificationReport. Requires the private key.
    def verify
      raise NoPrivateKey, "Verifying requires the private key." unless @rsa_pem.private?

      damaged = []

      saved_files.each do |file|
        error = begin
          file.verify!
          nil
        rescue IntegrityError, TruncatedBlock => e
          e
        end

        damaged << [file, error] if error
        yield file, error if block_given?
      end

      chain, chain_break = @commit_record.check(saved_files, origin: chain_origin)

      VerificationReport.new(
        files_checked: saved_files.size,
        damaged: damaged,
        uncommitted_bytes: @file_blocks.uncommitted_bytes,
        chain: chain,
        chain_break: chain_break,
        sealed: sealed?
      )
    end

    # Extracts every saved file into an existing directory, using FileBlock#extract_to (temp file
    # first, never overwrites, safe names, mtime restored, 0600).
    # A damaged file is skipped and extraction continues; filesystem errors (disk full, no
    # permission) stop it, since they would fail for every file.
    # Yields each file with the path written or the error; returns an ExtractionReport.
    # Requires the private key.
    # files: only extract these (saved files of this vault); default: all of them.
    def extract_all(dir, files: nil)
      raise NoPrivateKey, "Extracting requires the private key." unless @rsa_pem.private?
      raise ArgumentError, "#{dir} is not a directory" unless File.directory?(dir)

      selected = files || saved_files
      raise ArgumentError, "Only saved files of this vault can be extracted" unless (selected - saved_files).empty?

      written = []
      failed = []

      selected.each do |file|
        result = begin
          file.extract_to(dir)
        rescue IntegrityError, TruncatedBlock => e
          e
        end

        (result.is_a?(Exception) ? failed : written) << [file, result]
        yield file, result if block_given?
      end

      ExtractionReport.new(written: written, failed: failed)
    end

    # Like verify, but raises Tampered if the chain is broken, or IntegrityError if any file is
    # damaged or the chain can't be checked. Returns the report otherwise.
    def verify!(&block)
      report = verify(&block)
      raise Tampered, report.summary if report.tampered?
      raise IntegrityError, report.summary unless report.ok?

      report
    end

    # Whether the vault's chain starts at the owner's seal. Every vault RubyVault creates is
    # sealed. Readable with either key, but only verify (private key) checks the seal itself.
    def sealed?
      @flags.sealed?
    end

    # Bytes left over from an interrupted save (not part of the vault; removed by the next save).
    def uncommitted_bytes
      @file_blocks.uncommitted_bytes
    end

    def save!
      @vault_file.write_to(:signature, [10, 68, 123, 34].pack('C*')) # vault file signature
      @vault_file.write_uint8_t_to_section(:version, @version) # RubyVault version

      @flags.commit_changes!
      @metadata.commit_changes!
      @commit_record.commit_changes!
      @file_blocks.commit_changes! { |block| @commit_record.append!(block) }

      @vault_file.flush
    end

    def close
      @vault_file.close
    end

    # H(0) of the chain: the seal, or zeros for an unsealed vault. The seal needs the private key.
    private def chain_origin
      sealed? ? Seal.origin(@rsa_pem, @metadata.vault_id) : Chain::ORIGIN
    end

    private def saved_files
      files.reject(&:changes_pending?)
    end

    # Default inspect would print every key and decrypted name held by the child objects.
    def inspect
      "#<Archive v#{@version} files=#{files.size}>"
    end
  end
end
