# frozen_string_literal: true

require_relative 'test_helper'

class TestMetadata < VaultTestCase
  def test_encrypted_and_plain_rows
    create_vault do |archive|
      archive.metadata.add_metadata(key: 'title', value: 'Photos', encrypt: true)
      archive.metadata.add_metadata(key: 'created_by', value: 'me', encrypt: false)
    end

    assert_equal [['title', 'Photos', true], ['created_by', 'me', false]], rows(PRIVATE_KEY)
    assert_equal [['[ENCRYPTED]', '[ENCRYPTED]', true], ['created_by', 'me', false]], rows(PUBLIC_KEY)
  end

  def test_rows_added_in_a_later_session
    create_vault { |archive| archive.metadata.add_metadata(key: 'a', value: 'first', encrypt: true) }
    open_vault do |archive|
      archive.metadata.add_metadata(key: 'b', value: 'second', encrypt: true)
      archive.metadata.add_metadata(key: 'c', value: 'plain', encrypt: false)
      archive.metadata.add_metadata(key: 'd', value: 'third', encrypt: true)
      archive.save!
    end

    assert_equal [%w[a first], %w[b second], %w[c plain], %w[d third]], rows(PRIVATE_KEY).map { |key, value, _| [key, value] }
  end

  def test_public_key_cannot_add_metadata
    create_vault

    open_vault(PUBLIC_KEY) do |archive|
      assert_raises(RubyVault::NoPrivateKey) { archive.metadata.add_metadata(key: 'k', value: 'v', encrypt: false) }
    end
  end

  def test_keys_and_values_are_limited_to_255_bytes
    create_vault do |archive|
      assert_raises(ArgumentError) { archive.metadata.add_metadata(key: 'k' * 256, value: 'v', encrypt: true) }
      assert_raises(ArgumentError) { archive.metadata.add_metadata(key: 'k', value: 'v' * 256, encrypt: true) }
    end
  end

  def test_rows_fit_up_to_1472_bytes
    create_vault { |archive| fill_metadata(archive, 1472) }

    assert_equal 1472, rows(PRIVATE_KEY).sum { |key, value, _| 3 + key.bytesize + value.bytesize }
    assert_equal "\0" * 16, File.binread(@vault_path, 16, 2024), 'metadata must not overwrite the chain head'
    assert_equal 0, committed_length, 'metadata must not overwrite the commit marker'
  end

  def test_rows_over_1472_bytes_are_rejected
    RubyVault::Archive.open(@vault_path, rsa_pem: PRIVATE_KEY) do |archive|
      fill_metadata(archive, 1473)

      assert_raises(RubyVault::MetadataFull) { archive.save! }
    end
  end

  def test_changed_metadata_is_detected
    create_vault { |archive| archive.metadata.add_metadata(key: 'title', value: 'Photos', encrypt: false) }
    flip_byte(@vault_path, 525) # inside the plaintext value

    assert_raises(RubyVault::IntegrityError) { open_vault }
  end

  def test_changed_header_is_detected
    create_vault
    flip_byte(@vault_path, 5) # flags byte - covered by the metadata tag

    assert_raises(RubyVault::IntegrityError) { open_vault }
  end

  private

  def rows(key)
    open_vault(key) { |archive| archive.metadata.to_a.map { |row| [row[:key], row[:value], row[:encrypted]] } }
  end

  # Adds encrypted rows that take exactly `total` bytes (3 header bytes + key + value each).
  def fill_metadata(archive, total)
    remaining = total
    while remaining.positive?
      value_size = [remaining - 4, 255].min
      archive.metadata.add_metadata(key: 'k', value: 'v' * value_size, encrypt: true)
      remaining -= 4 + value_size
    end
  end
end
