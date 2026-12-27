# frozen_string_literal: true

require_relative 'test_helper'

# The header stores the SHA-256 of the vault's public key, so a key of another vault is refused
# when opening - before a writer can add files that the owner could never open.
class TestKeyFingerprint < VaultTestCase
  FINGERPRINT_START = RubyVault::VaultFile::SECTION_BOUNDARIES[:key_fingerprint][:start]

  def setup
    super
    create_vault
    add_files(write_file('a.txt', 'a'))
  end

  def test_stores_the_sha256_of_the_public_key
    expected = OpenSSL::Digest::SHA256.digest(PUBLIC_KEY.public_to_der)

    assert_equal expected, File.binread(@vault_path, 32, FINGERPRINT_START)
    assert_equal "SHA256:#{expected.unpack1('H*')}", open_vault(&:key_fingerprint)
    assert_equal open_vault(&:key_fingerprint), open_vault(PUBLIC_KEY, &:key_fingerprint), 'same for both halves'
  end

  def test_public_key_of_another_vault_is_refused
    before = File.binread(@vault_path)

    error = assert_raises(RubyVault::WrongKey) { add_files(write_file('b.txt', 'b'), key: OTHER_PUBLIC_KEY) }

    assert_match(/does not belong to this vault/, error.message)
    assert_equal before, File.binread(@vault_path), 'nothing was written'
    assert_equal :intact, open_vault(&:verify).chain
  end

  def test_private_key_of_another_vault_is_refused
    assert_raises(RubyVault::WrongKey) { open_vault(OTHER_PRIVATE_KEY) }
  end

  def test_saves_with_the_public_key_keep_the_fingerprint
    before = File.binread(@vault_path, 32, FINGERPRINT_START)

    add_files(write_file('b.txt', 'b'), key: PUBLIC_KEY)

    assert_equal before, File.binread(@vault_path, 32, FINGERPRINT_START)
    assert open_vault(&:verify).ok?
  end

  def test_changed_fingerprint_is_refused_with_either_key
    flip_byte(@vault_path, FINGERPRINT_START + 3)

    assert_raises(RubyVault::WrongKey) { open_vault(PUBLIC_KEY) }
    assert_raises(RubyVault::WrongKey) { open_vault }
  end

  def test_replacing_the_fingerprint_is_noticed_by_the_owner
    other_fingerprint = OpenSSL::Digest::SHA256.digest(OTHER_PUBLIC_KEY.public_to_der)
    File.open(@vault_path, 'r+b') do |file| # what someone would do to let another key in
      file.pos = FINGERPRINT_START
      file.write(other_fingerprint)
    end

    assert open_vault(OTHER_PUBLIC_KEY, &:files), 'the other key gets past the fingerprint check...'
    assert_raises(RubyVault::WrongKey) { open_vault } # ...but the owner's key no longer gets in
  end
end
