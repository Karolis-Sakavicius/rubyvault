# Metadata table
#
# 0 (1 byte): flags
# 1 (1 byte): key length (k)
# 2 (1 byte): value length (v)
# 3-(3+k-1) (k bytes): key
# (3+k)-(3+k+v-1) (v bytes): value

# Flags:
# bit 7 (0x80): encrypted (1 - encrypted, 0 - plaintext)
# bits 0-6: reserved
require_relative 'vault_file'
require_relative 'errors'

module RubyVault
  class Metadata
    # Metadata section is bytes 552-2023; the rows are followed by a 32-byte HMAC tag, which
    # covers the whole header up to the end of the rows (bytes 0 ... 551+T).
    ROWS_START = VaultFile::SECTION_BOUNDARIES[:metadata][:start]
    MAX_ROWS_SIZE = 2024 - ROWS_START - 32 # 1440
    OAEP_OPTIONS = {
      "rsa_padding_mode" => "oaep",
      "rsa_oaep_md"      => "sha256",
      "rsa_mgf1_md"      => "sha256"
    }.freeze

    def initialize(rsa_pem, vault_file)
      @rsa_pem = rsa_pem
      @vault_file = vault_file
      @metadata = []

      if @vault_file.empty?
        @needs_initialization = true
        initialize_metadata
      else
        read_keys
      end

      read_metadata unless @vault_file.empty?
    end

    def read_keys
      @metadata_key_enc = @vault_file.read_from(:metadata_key, 512)
      @size = @vault_file.read_uint16_t_from_section(:metadata_length)

      if @rsa_pem.private?
        derive_keys

        region = @vault_file.read_from(:header, ROWS_START + @size)
        stored = @vault_file.read_from(:metadata, 32, position: @size)
        expected = OpenSSL::HMAC.digest("SHA256", @mac_key, region)

        raise IntegrityError unless OpenSSL.fixed_length_secure_compare(stored, expected)
      end
    end

    def initialize_metadata
      m = OpenSSL::Random.random_bytes(32)
      @metadata_key_enc = @rsa_pem.encrypt(m, OAEP_OPTIONS)
      @size = 0

      derive_keys
    end

    def derive_keys
      m = decrypt_metadata_key
      @enc_key = hkdf(m, "rubyvault v4 meta enc")
      @mac_key = hkdf(m, "rubyvault v4 meta mac")

      @cipher = OpenSSL::Cipher.new("aes-256-ctr").decrypt
      @cipher.key = @enc_key
      @cipher.iv = "\0" * 16
    end

    def read_metadata
      @vault_file.lock_into(:metadata) do
        bytes_read = 0

        while bytes_read < @size
          row = read_metadata_row
          @metadata << {key: row[:key], value: row[:value], encrypted: row[:encrypted]}

          bytes_read += row[:bytes_read]
        end
      end
    end

    def read_metadata_row
      flags = @vault_file.read_uint8_t.to_s(2).rjust(8, '0')
      key_length = @vault_file.read_uint8_t
      value_length = @vault_file.read_uint8_t

      key_enc = @vault_file.read(key_length)
      value_enc = @vault_file.read(value_length)

      if flags[0] == '1' && @cipher
        key = !key_enc.empty? ? @cipher.update(key_enc) : ''
        value = !value_enc.empty? ? @cipher.update(value_enc) : ''
      elsif flags[0] == '1'
        key = '[ENCRYPTED]'
        value = '[ENCRYPTED]'
      else
        key = key_enc
        value = value_enc
      end

      {key: key, value: value, encrypted: flags[0] == '1', bytes_read: 3 + key_length + value_length}
    end

    def decrypt_metadata_key
      m = @rsa_pem.decrypt(@metadata_key_enc, OAEP_OPTIONS)
      raise WrongKey unless m.bytesize == 32

      m
    rescue OpenSSL::PKey::PKeyError
      raise WrongKey
    end

    def hkdf(m, info)
      OpenSSL::KDF.hkdf(m, salt: "", info: info, length: 32, hash: "SHA256")
    end

    def add_metadata(key:, value:, encrypt:)
      raise NoPrivateKey unless @mac_key
      raise ArgumentError, "key/value max 255 bytes" if key.to_s.bytesize > 255 || value.to_s.bytesize > 255

      @metadata << {key: key, value: value, encrypted: encrypt, pending: true}
    end

    def changes_pending?
      @metadata.any? { |meta| meta[:pending] == true } || @needs_initialization
    end

    def to_a
      @metadata
    end

    # Identifies the vault for its seal: SHA-256 of the padlocked metadata key (header bytes
    # 6-517), which is random and unique per vault. Readable with either key.
    def vault_id
      OpenSSL::Digest::SHA256.digest(@metadata_key_enc)
    end

    # Default inspect would print @enc_key, @mac_key and decrypted values.
    def inspect
      "#<Metadata rows=#{@metadata.size}#{' pending' if changes_pending?}>"
    end

    def commit_changes!
      return unless changes_pending?

      if @metadata.sum { |meta| 3 + meta[:key].to_s.bytesize + meta[:value].to_s.bytesize } > MAX_ROWS_SIZE
        raise MetadataFull
      end

      if @needs_initialization
        @vault_file.write_uint16_t_to_section(:metadata_length, @size)
        @vault_file.lock_into(:metadata_key) { @vault_file << @metadata_key_enc }
        @needs_initialization = false
      end

      @vault_file.lock_into(:metadata) do
        @vault_file.move_to @size

        write_rows
      end

      bytes_written = @metadata.sum { |meta| meta[:bytes_written] || 0 }
      @size += bytes_written

      @vault_file.lock_into(:metadata_length) { @vault_file.write_uint16_t(@size) }

      @metadata.each do |meta|
        meta.delete(:bytes_written)
      end

      region = @vault_file.read_from(:header, ROWS_START + @size)
      tag = OpenSSL::HMAC.digest("SHA256", @mac_key, region)
      @vault_file.write_to(:metadata, tag, position: @size)

      true
    end

    private

    def write_rows
      @metadata.filter { |meta| meta[:pending] }.each do |meta|
        key = meta[:key].to_s.b
        value = meta[:value].to_s.b

        if meta[:encrypted]
          key = @cipher.update(key) unless key.empty?
          value = @cipher.update(value) unless value.empty?
        end

        @vault_file.write_uint8_t(meta[:encrypted] ? 0x80 : 0x00)
        @vault_file.write_uint8_t(key.bytesize)
        @vault_file.write_uint8_t(value.bytesize)
        @vault_file << key
        @vault_file << value

        meta.delete(:pending)
        meta[:bytes_written] = 3 + key.bytesize + value.bytesize
      end
    end
  end
end
