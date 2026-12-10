# frozen_string_literal: true

require_relative 'cli_test_case'

class TestCLIKeygen < CLITestCase
  def setup
    super
    @prefix = path('photos')
  end

  def test_protected_key_pair_that_works_with_a_vault
    out = assert_success(rubyvault('keygen', @prefix, answers: [PASSPHRASE, PASSPHRASE]))

    assert_match(/passphrase-protected/, out)
    assert_equal ["New passphrase for #{@prefix}.key: ", 'Repeat the passphrase: '], @prompts
    assert_match(/BEGIN ENCRYPTED PRIVATE KEY/, File.read("#{@prefix}.key"))
    assert_equal 0o600, File.stat("#{@prefix}.key").mode & 0o777

    env = { 'RUBYVAULT_PASSPHRASE' => PASSPHRASE }
    assert_success(rubyvault('create', @vault_path, '--key', "#{@prefix}.key", env: env))
    assert_success(rubyvault('add', @vault_path, write_file('a.txt', 'a'), '--key', "#{@prefix}.pub"))
    assert_match(/1  a\.txt/, assert_success(rubyvault('list', @vault_path, '--key', "#{@prefix}.key", env: env)))
  end

  def test_unprotected_key_pair
    out = assert_success(rubyvault('keygen', @prefix, '--no-passphrase'))

    assert_match(/NOT passphrase-protected/, out)
    assert_empty @prompts
    assert_match(/BEGIN PRIVATE KEY/, File.read("#{@prefix}.key"))
    assert_match(/BEGIN PUBLIC KEY/, File.read("#{@prefix}.pub"))
    assert_equal 4096, OpenSSL::PKey.read(File.read("#{@prefix}.key")).n.num_bits
  end

  def test_passphrase_mismatch
    assert_fails(rubyvault('keygen', @prefix, answers: ['one', 'two']), 1, /passphrases don't match/)
    refute File.exist?("#{@prefix}.key")
  end

  def test_empty_passphrase
    assert_fails(rubyvault('keygen', @prefix, answers: ['', '']), 1, /empty passphrase - use --no-passphrase/)
    refute File.exist?("#{@prefix}.key")
  end

  def test_no_terminal_for_the_passphrase
    assert_fails(rubyvault('keygen', @prefix, answers: [nil]), 1, /no terminal to ask for a passphrase/)
  end

  def test_never_overwrites_keys
    File.write("#{@prefix}.pub", 'existing')

    assert_fails(rubyvault('keygen', @prefix, '--no-passphrase'), 1, /photos\.pub already exists - not overwriting it/)
    assert_equal 'existing', File.read("#{@prefix}.pub")
    refute File.exist?("#{@prefix}.key")
  end
end
