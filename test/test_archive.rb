# frozen_string_literal: true

require_relative 'test_helper'

class TestArchive < VaultTestCase
  def test_files_added_with_public_key_are_readable_with_private_key
    create_vault
    add_files(write_file('photo.jpg', 'jpeg bytes'), write_file('notes.txt', 'hello'))

    open_vault do |archive|
      assert_equal %w[photo.jpg notes.txt], archive.files.map(&:name)
      assert_equal ['jpeg bytes', 'hello'], archive.files.map { |file| contents_of(file) }
    end
  end

  def test_public_key_cannot_see_names
    create_vault
    add_files(write_file('photo.jpg', 'jpeg bytes'))

    open_vault(PUBLIC_KEY) do |archive|
      assert_equal ['[ENCRYPTED]'], archive.files.map(&:name)
      assert_raises(RubyVault::NoPrivateKey) { contents_of(archive.files.first) }
    end
  end

  def test_new_vault_requires_private_key
    error = assert_raises(RubyVault::NoPrivateKey) { open_vault(PUBLIC_KEY) }

    assert_match(/requires private key/, error.message)
    refute File.exist?(@vault_path), 'no file should be created'
  end

  def test_rejects_keys_that_are_not_4096_bits
    small_key = OpenSSL::PKey::RSA.generate(2048)

    assert_raises(ArgumentError) { RubyVault::Archive.open(@vault_path, rsa_pem: small_key) }
  end

  def test_wrong_private_key
    create_vault
    add_files(write_file('a.txt', 'a'))
    before = File.binread(@vault_path)

    error = assert_raises(RubyVault::WrongKey) { open_vault(OTHER_PRIVATE_KEY) }

    assert_match(/does not belong to this vault/, error.message)
    assert_equal before, File.binread(@vault_path), 'the vault must not be touched'
    Timeout.timeout(5) { assert_equal ['a.txt'], open_vault { |archive| archive.files.map(&:name) } }
  end

  def test_damaged_vault_key_area
    create_vault
    flip_byte(@vault_path, 100) # inside the RSA-encrypted metadata key (bytes 6-517)

    assert_raises(RubyVault::WrongKey) { open_vault }
  end

  def test_rejects_other_format_versions
    File.binwrite(@vault_path, [10, 68, 123, 34, 2, 0].pack('C*').ljust(FILE_BLOCKS_START, "\0"))

    error = assert_raises(RubyVault::UnsupportedVersion) { open_vault }
    assert_equal 'Vault version 2, expected 3', error.message
  end

  def test_rejects_files_that_are_not_vaults
    File.binwrite(@vault_path, 'NOT A VAULT' * 300)

    assert_raises(RubyVault::SignatureMismatchError) { open_vault }
  end

  def test_open_with_block_returns_the_result_and_closes_the_vault
    create_vault
    archive = nil

    result = open_vault { |opened| archive = opened; :result }

    assert_equal :result, result
    assert archive.instance_variable_get(:@vault_file).instance_variable_get(:@file).closed?
  end

  def test_inspect_does_not_leak_secrets
    create_vault { |archive| archive.metadata.add_metadata(key: 'owner', value: 'secret-owner', encrypt: true) }
    add_files(write_file('secret-name.txt', 'x'))

    open_vault do |archive|
      [archive, archive.metadata, archive.files.first].each do |object|
        refute_match(/secret|@rsa_pem|key/i, object.inspect)
      end
      assert_equal '#<Archive v3 files=1>', archive.inspect
    end
  end

  def test_everything_lives_in_the_rubyvault_namespace
    leaked = %i[Archive Metadata Flags FileBlocks FileBlock VaultFile IntegrityError TruncatedBlock].select do |name|
      Object.const_defined?(name, false)
    end

    assert_empty leaked
  end

  def test_every_error_inherits_from_rubyvault_error
    errors = RubyVault.constants.map { |name| RubyVault.const_get(name) }.select { |c| c.is_a?(Class) && c < StandardError }

    assert_operator errors.size, :>=, 10
    errors.each { |error| assert_operator error, :<=, RubyVault::Error }
  end

  def test_versions
    assert_equal 3, RubyVault::Archive::FORMAT_VERSION
    assert_match(/\A\d+\.\d+\.\d+\z/, RubyVault::VERSION)
  end
end
