# frozen_string_literal: true

require_relative 'test_helper'

# Every vault RubyVault creates is sealed: its chain starts at a value only the private key can
# compute, so a whole replacement vault - with a chain its maker built from scratch - is caught.
class TestSeal < VaultTestCase
  FLAGS_POSITION = RubyVault::VaultFile::SECTION_BOUNDARIES[:flags][:start]
  CHAIN_HEAD_START = RubyVault::VaultFile::SECTION_BOUNDARIES[:chain_head][:start]

  def setup
    super
    create_vault
  end

  def test_new_vaults_are_sealed
    assert_equal RubyVault::Flags::SEALED, File.binread(@vault_path, 1, FLAGS_POSITION).ord
    assert_equal seal_of, File.binread(@vault_path, 16, CHAIN_HEAD_START), 'an empty vault\'s head is the seal'
    assert open_vault(&:sealed?)
    assert open_vault(PUBLIC_KEY, &:sealed?), 'the flag is readable with the public key'
  end

  def test_verify_checks_against_the_seal
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))

    report = open_vault(&:verify)

    assert report.sealed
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

  # Flags are covered by the metadata tag: if a save with only the public key rewrote them,
  # the vault would no longer open with the private key.
  def test_saves_with_the_public_key_leave_the_flags_alone
    add_files(write_file('a.txt', 'a'))
    add_files(write_file('b.txt', 'b'), key: PUBLIC_KEY)

    assert_equal RubyVault::Flags::SEALED, File.binread(@vault_path, 1, FLAGS_POSITION).ord
    assert_equal :intact, open_vault(&:verify).chain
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

  def test_a_new_chain_starting_at_zeros_is_detected
    add_files(write_file('a.txt', 'a'))

    restart_chain(RubyVault::Chain::ORIGIN) # pretending to be unsealed doesn't help: the flag says sealed
    add_files(write_file('evil.txt', 'evil'), key: PUBLIC_KEY)

    assert_equal :tampered, open_vault(&:verify).chain
  end

  def test_clearing_the_sealed_flag_breaks_the_metadata_tag
    flip_byte(@vault_path, FLAGS_POSITION)

    assert_raises(RubyVault::IntegrityError) { open_vault }
  end

  # --- unsealed vaults ------------------------------------------------------------------------

  def test_unsealed_vaults_still_check_the_chain
    create_unsealed_vault(write_file('a.txt', 'a'), vault_path: path('unsealed.rvault'))
    add_files(write_file('b.txt', 'b'), vault_path: path('unsealed.rvault'))

    report = open_vault(PRIVATE_KEY, path('unsealed.rvault'), &:verify)

    refute report.sealed
    assert_equal :intact, report.chain
    assert report.ok?, 'unsealed is a warning, not a failure'
    assert_equal 'All 2 files intact; not sealed', report.summary
    refute open_vault(PUBLIC_KEY, path('unsealed.rvault'), &:sealed?)
  end

  def test_unsealed_vaults_still_detect_removal
    unsealed = path('unsealed.rvault')
    create_unsealed_vault(write_file('a.txt', 'a'), write_file('b.txt', 'b'), vault_path: unsealed)
    last = block_offsets(unsealed).last

    File.truncate(unsealed, FILE_BLOCKS_START + last)
    File.open(unsealed, 'r+b') do |file|
      file.pos = COMMITTED_LENGTH_START
      file.write([last].pack('Q<'))
    end

    assert_equal :tampered, open_vault(PRIVATE_KEY, unsealed, &:verify).chain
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
