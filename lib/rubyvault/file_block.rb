# ┌────────┬──────┬─────────────────────┬──────────────────────────────────────────────────────────────────────┐
# │ Offset │ Size │        Field        │                                Notes                                 │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 0      │ 16   │ signature           │ as before                                                            │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 16     │ 512  │ padlocked K         │ RSA-OAEP-SHA256                                                      │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 528    │ 8    │ contents length L   │ Q<                                                                   │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 536    │ 8    │ mtime               │ Q<, can change on rename                                             │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 544    │ 12   │ name nonce          │ random, new on every rename                                          │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 556    │ 256  │ encrypted name area │ AES-256-GCM; name (no NUL bytes), zero-padded to 256                 │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 812    │ 16   │ name tag            │                                                                      │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 828    │ L    │ encrypted contents  │ AES-256-GCM, zero nonce                                              │
# ├────────┼──────┼─────────────────────┼──────────────────────────────────────────────────────────────────────┤
# │ 828+L  │ 16   │ contents tag        │                                                                      │
# └────────┴──────┴─────────────────────┴──────────────────────────────────────────────────────────────────────┘
require 'openssl'
require_relative 'errors'

module RubyVault
  class FileBlock
    SIGNATURE = "\x10\xF4\xE8\x0C\x18\x72\xA3\x5D\x30\x66\xCB\xE3\x62\xA5\xCF\x31".b
    HEADER_SIZE = 828
    TAG_SIZE = 16
    NAME_SIZE = 256
    CHUNK_SIZE = 1024 * 1024
    MAX_FILENAME_BYTES = 255 # limit of common filesystems (ext4, NTFS, APFS)
    MAX_EXTENSION_BYTES = 32 # longer "extensions" are treated as part of the name
    EXTRACTED_FILE_MODE = 0o600
    OAEP_OPTIONS = {
      "rsa_padding_mode" => "oaep",
      "rsa_oaep_md"      => "sha256",
      "rsa_mgf1_md"      => "sha256"
    }.freeze

    # name: / mtime: override the stored name and modification time (default: taken from the file).
    def self.build(vault_file:, rsa_pem:, offset:, filename:, name: nil, mtime: nil)
      new(vault_file: vault_file, rsa_pem: rsa_pem, offset: offset, dirty: true, filename: filename, name: name, mtime: mtime)
    end

    def initialize(vault_file:, rsa_pem:, offset:, dirty: false, filename: nil, name: nil, mtime: nil)
      @vault_file = vault_file
      @rsa_pem = rsa_pem
      @offset = offset
      @dirty = dirty
      @filename = filename
      @name = name&.to_s
      @mtime = mtime

      dirty ? initialize_object : read_file
    end

    attr_reader :offset, :content_length, :mtime

    def size
      HEADER_SIZE + @content_length + TAG_SIZE
    end

    def name
      return '[DAMAGED]' if damaged?

      @name || '[ENCRYPTED]'
    end

    def damaged?
      !@damage.nil?
    end

    attr_reader :damage

    # Contents are authenticated separately from the name, so a block whose name area is damaged
    # may still extract fine; if the contents are damaged too, this raises IntegrityError.
    def extract(io)
      raise NotCommitted, "File block at offset #{@offset} has not been saved yet" if @dirty
      raise NoPrivateKey unless @rsa_pem.private?
      raise IntegrityError, "Contents tag missing at offset #{@offset}" unless @contents_tag&.bytesize == TAG_SIZE

      cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      cipher.key = keys[:content]
      cipher.iv = "\0" * 12
      cipher.auth_tag = @contents_tag
      cipher.auth_data = @header.byteslice(0, 536)

      position = @offset + HEADER_SIZE
      remaining = @content_length

      while remaining > 0
        length = [remaining, CHUNK_SIZE].min
        chunk = @vault_file.read_from(:file_blocks, length, position: position)
        raise TruncatedBlock unless chunk&.bytesize == length

        io.write(cipher.update(chunk))
        position += length
        remaining -= length
      end

      io.write(cipher.final)
      io
    rescue OpenSSL::Cipher::CipherError
      raise IntegrityError, "Contents at offset #{@offset} failed authentication"
    end

    def verify!
      raise NotCommitted, "File block at offset #{@offset} has not been saved yet" if @dirty
      raise NoPrivateKey unless @rsa_pem.private?
      raise @damage if damaged?

      extract(NullOutput.new)
      true
    end

    # Extracts the file into an existing directory and returns the path it was written to.
    #
    # - Contents go to a temporary file first and are moved into place only after they were
    #   fully authenticated, so a damaged block never leaves a partial file behind.
    # - Existing files are never overwritten: "photo.jpg" becomes "photo (1).jpg", "photo (2).jpg"...
    # - Names are untrusted (anyone with the public key can add a block), so only the last path
    #   component is used - "../../x" is written as "x", inside dir.
    # - Damaged blocks whose contents are intact are written as "damaged-block-<offset>".
    # - The stored mtime is restored.
    # - The file is readable and writable only by its owner (0600), like the vault's contents.
    def extract_to(dir)
      raise ArgumentError, "#{dir} is not a directory" unless File.directory?(dir)

      temp_path = File.join(dir, ".rubyvault-#{OpenSSL::Random.random_bytes(8).unpack1('H*')}.tmp")

      File.open(temp_path, File::WRONLY | File::CREAT | File::EXCL | File::BINARY, EXTRACTED_FILE_MODE) do |file|
        extract(file)
        file.flush
        file.fsync
      end

      File.utime(Time.now, Time.at(@mtime), temp_path)

      target = reserve_path(dir)
      File.rename(temp_path, target)

      target
    ensure
      File.delete(temp_path) if temp_path && File.exist?(temp_path)
    end

    def changes_pending?
      @dirty
    end

    def chain_key
      keys[:chain]
    end

    # Swallows everything written to it, so verify! can run the decryption without keeping the output.
    class NullOutput
      def write(*data)
        data.sum(&:bytesize)
      end
    end
    private_constant :NullOutput

    # Default inspect would print @keys (raw name/content/chain keys) and the decrypted name.
    def inspect
      "#<FileBlock offset=#{@offset} size=#{@content_length} mtime=#{@mtime}#{' dirty' if @dirty}#{' damaged' if damaged?}>"
    end

    def commit_changes!
      return unless changes_pending?

      name = @name.b
      raise IOError, "#{@filename} changed size since it was added" unless File.size(@filename) == @content_length

      k = OpenSSL::Random.random_bytes(32)
      @keys = derive_keys(k)
      @key_enc = @rsa_pem.encrypt(k, OAEP_OPTIONS)
      raise ArgumentError, "RSA key must be 4096 bits" unless @key_enc.bytesize == 512

      @name_nonce = OpenSSL::Random.random_bytes(12)
      @header = SIGNATURE + @key_enc + [@content_length, @mtime].pack("Q<Q<") + @name_nonce

      name_cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
      name_cipher.key = @keys[:name]
      name_cipher.iv = @name_nonce
      name_cipher.auth_data = @header
      name_area = name.ljust(NAME_SIZE, "\0")
      @header += name_cipher.update(name_area) + name_cipher.final + name_cipher.auth_tag

      content_cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
      content_cipher.key = @keys[:content]
      content_cipher.iv = "\0" * 12
      content_cipher.auth_data = @header.byteslice(0, 536)

      @vault_file.write_to(:file_blocks, @header, position: @offset)

      position = @offset + HEADER_SIZE
      written = 0

      File.open(@filename, "rb") do |file|
        while (chunk = file.read(CHUNK_SIZE))
          @vault_file.write_to(:file_blocks, content_cipher.update(chunk), position: position)
          position += chunk.bytesize
          written += chunk.bytesize
        end
      end

      raise IOError, "Expected #{@content_length} bytes from #{@filename}, read #{written}" unless written == @content_length

      content_cipher.final # compute the auth tag
      @vault_file.write_to(:file_blocks, content_cipher.auth_tag, position: position)

      @dirty = false
      @filename = nil
      read_file

      true
    end

    private

    def initialize_object
      raise ArgumentError, "#{@filename} is not a regular file" unless File.file?(@filename)

      @content_length = File.size(@filename)
      @mtime = (@mtime || File.mtime(@filename)).to_i
      @name ||= File.basename(@filename)

      validate_name!
    end

    # Last path component of the stored name, safe to create inside a directory.
    def safe_filename
      return "damaged-block-#{@offset}" if damaged?

      name = File.basename(@name.scrub('_'))
      return "file-#{@offset}" if name.empty? || %w[. .. /].include?(name)

      name
    end

    # Claims the first free name ("name.ext", "name (1).ext", ...) by creating an empty file
    # exclusively - so two extractions can't pick the same name - which the caller then replaces.
    def reserve_path(dir)
      name = safe_filename
      extension = File.extname(name)
      extension = '' if extension.bytesize > MAX_EXTENSION_BYTES
      stem = name.delete_suffix(extension)

      (0..).each do |n|
        candidate = File.join(dir, fit_filename(stem, "#{" (#{n})" if n.positive?}#{extension}"))

        begin
          File.open(candidate, File::WRONLY | File::CREAT | File::EXCL) {}
          return candidate
        rescue Errno::EEXIST
          next
        end
      end
    end

    # Shortens the stem (whole characters, never splitting UTF-8) until the name fits the filesystem.
    def fit_filename(stem, ending)
      stem = stem.chop while (stem + ending).bytesize > MAX_FILENAME_BYTES && !stem.empty?
      stem + ending
    end

    def validate_name!
      raise ArgumentError, "File name must not be empty" if @name.empty?
      raise ArgumentError, "File name must be valid UTF-8" unless @name.dup.force_encoding("UTF-8").valid_encoding?
      raise ArgumentError, "File name must not contain NUL bytes" if @name.include?("\0")
      raise ArgumentError, "File name is #{@name.bytesize} bytes, max #{NAME_SIZE}" if @name.bytesize > NAME_SIZE
    end

    def decrypt_name
      raise IntegrityError unless @name_tag.bytesize == TAG_SIZE

      cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      cipher.key = keys[:name]
      cipher.iv = @name_nonce
      cipher.auth_tag = @name_tag
      cipher.auth_data = @header.byteslice(0, 556)

      area = cipher.update(@name_enc) + cipher.final

      @name = area.split("\0", 2).first.force_encoding("UTF-8")
    rescue OpenSSL::Cipher::CipherError
      raise IntegrityError, "File name at offset #{@offset} failed authentication"
    end

    def keys
      @keys ||= begin
        k = @rsa_pem.decrypt(@key_enc, OAEP_OPTIONS)
        raise IntegrityError, "File key at offset #{@offset} has the wrong length" unless k.bytesize == 32

        derive_keys(k)
      end
    rescue OpenSSL::PKey::PKeyError
      raise IntegrityError, "File key at offset #{@offset} cannot be decrypted with this private key"
    end

    # K -> name key + content key + chain key. The info labels are part of the file format.
    def derive_keys(k)
      {
        name: OpenSSL::KDF.hkdf(k, salt: "", info: "rubyvault v4 name", length: 32, hash: "SHA256"),
        content: OpenSSL::KDF.hkdf(k, salt: "", info: "rubyvault v4 data", length: 32, hash: "SHA256"),
        chain: OpenSSL::KDF.hkdf(k, salt: "", info: "rubyvault v4 chain", length: 32, hash: "SHA256")
      }
    end

    def read_file
      @header = @vault_file.read_from(:file_blocks, HEADER_SIZE, position: @offset)
      raise TruncatedBlock if @header.nil? || @header.bytesize < HEADER_SIZE

      @signature = @vault_file.read_from(:file_blocks, 16, position: @offset)
      raise IntegrityError, "No file block signature at offset #{@offset}" unless @signature == SIGNATURE

      @key_enc = @vault_file.read_from(:file_blocks, 512, position: @offset + 16)
      @content_length = @vault_file.read_uint64_t_from_section(:file_blocks, position: @offset + 528)
      @mtime = @vault_file.read_uint64_t_from_section(:file_blocks, position: @offset + 536)
      @name_nonce = @vault_file.read_from(:file_blocks, 12, position: @offset + 544)
      @name_enc = @vault_file.read_from(:file_blocks, 256, position: @offset + 556)
      @name_tag = @vault_file.read_from(:file_blocks, 16, position: @offset + 812)
      @contents_tag = @vault_file.read_from(:file_blocks, 16, position: @offset + 828 + @content_length)

      decrypt_name_or_mark_damaged if @rsa_pem.private?
    end

    # Only cryptographic damage is tolerated here. Structural damage (missing signature, a length
    # running past the committed data) still stops the vault from opening, because the position
    # of every following block depends on this block's length field.
    def decrypt_name_or_mark_damaged
      @damage = nil
      decrypt_name
    rescue IntegrityError => e
      @damage = e
      @name = nil
    end
  end
end
