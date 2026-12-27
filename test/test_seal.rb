# frozen_string_literal: true

require_relative 'test_helper'

# Every vault's chain starts at the owner's seal, a value only the private key can compute, so a
# whole replacement vault - with a chain its maker built from scratch - is caught.
class TestSeal < VaultTestCase
  CHAIN_HEAD_START = RubyVault::VaultFile::SECTION_BOUNDARIES[:chain_head][:start]

  def setup
    super
    create_vault
  end

  def test_a_new_vault_starts_at_the_seal
    assert_equal seal_of, File.binread(@vault_path, 16, CHAIN_HEAD_START), 'an empty vault\'s head is the seal'
  end

  def test_verify_checks_against_the_seal
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))

    report = open_vault(&:verify)

    assert_equal :intact, report.chain
    assert report.ok?
    assert_equal 'All 2 files intact', report.summary
  end

  def test_the_seal_is_different_for_every_vault_and_key
    other_vault = path('other.rvault')
    create_vault(other_vault)

    seals = [seal_of, seal_of(other_vault), seal_of(key: OTHER_PRIVATE_KEY)]

    assert_equal 3, seals.uniq.size
    assert(seals.all? { |seal| seal.bytesize == 16 })
  end

  def test_the_seal_needs_the_private_key
    assert_raises(RubyVault::NoPrivateKey) { RubyVault::Seal.origin(PUBLIC_KEY, 'x' * 32) }
  end

  def test_the_seal_does_not_depend_on_how_the_key_is_stored
    encrypted_pem = PRIVATE_KEY.export(OpenSSL::Cipher.new('aes-256-cbc'), 'secret')
    reloaded = OpenSSL::PKey::RSA.new(encrypted_pem, 'secret')

    assert_equal seal_of, seal_of(key: reloaded)
  end

  # --- replacement vaults -------------------------------------------------------------------

  def test_a_new_chain_on_the_real_header_is_detected
    add_files(write_file('a.txt', 'a'))

    restart_chain(OpenSSL::Random.random_bytes(16)) # the attacker can only guess the seal
    add_files(write_file('evil.txt', 'evil'), key: PUBLIC_KEY)

    report = open_vault(&:verify)
    assert_equal :tampered, report.chain
    assert report.tampered?
  end

  # A chain starting at zeros is what an unsealed vault - if anything made one - would look like.
  def test_a_chain_starting_at_zeros_is_tampered
    add_files(write_file('a.txt', 'a'))

    restart_chain("\0" * 16)
    add_files(write_file('evil.txt', 'evil'), key: PUBLIC_KEY)

    report = open_vault(&:verify)
    assert_equal :tampered, report.chain
    assert_equal 'All 1 file intact; chain broken: files were removed, reordered or replaced, ' \
                 'or the vault was not created with this key', report.summary
  end

  private

  # What someone without the private key can do to replace a vault: throw away every block and
  # start a fresh chain from a head of their choice.
  def restart_chain(head)
    File.truncate(@vault_path, FILE_BLOCKS_START)
    File.open(@vault_path, 'r+b') do |file|
      file.pos = CHAIN_HEAD_START
      file.write(head + [0].pack('Q<'))
    end
  end
end
