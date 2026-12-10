# frozen_string_literal: true

require_relative 'cli_test_case'

# Behaviour shared by all commands: help, keys, passphrases, errors and exit codes.
class TestCLI < CLITestCase
  def setup
    super
    create_vault
    add_files(write_file('a.txt', 'a'))
  end

  # --- help and usage -----------------------------------------------------------------

  def test_help_lists_every_command
    [[], ['help'], ['--help']].each do |args|
      out = assert_success(rubyvault(*args))

      %w[add create extract info keygen list verify].each { |command| assert_match(/^  #{command} /, out) }
    end
  end

  def test_command_help
    assert_match(/Usage: rubyvault list VAULT/, assert_success(rubyvault('help', 'list')))
    assert_match(/--lock-timeout SECONDS/, assert_success(rubyvault('list', '--help')))
  end

  def test_version
    assert_equal "rubyvault #{RubyVault::VERSION} (vault format v3)\n", assert_success(rubyvault('--version'))
  end

  def test_usage_errors_exit_with_2
    assert_fails(rubyvault('bogus'), 2, /unknown command 'bogus'/)
    assert_fails(rubyvault('help', 'bogus'), 2, /unknown command 'bogus'/)
    assert_fails(rubyvault('list', @vault_path, '--bogus'), 2, /invalid option: --bogus/)
    assert_fails(rubyvault('list', '--key', @public_key), 2, /wrong number of arguments/)
    assert_fails(rubyvault('list', @vault_path, 'extra', '--key', @public_key), 2, /wrong number of arguments/)
  end

  # --- keys ---------------------------------------------------------------------------

  def test_key_from_option_or_environment
    assert_match(/a\.txt/, assert_success(rubyvault('list', @vault_path, '--key', @private_key)))
    assert_match(/a\.txt/, assert_success(rubyvault('list', @vault_path, '-k', @private_key)))
    assert_match(/a\.txt/, assert_success(rubyvault('list', @vault_path, env: { 'RUBYVAULT_KEY' => @private_key })))
  end

  def test_option_wins_over_environment
    out = assert_success(rubyvault('list', @vault_path, '--key', @public_key, env: { 'RUBYVAULT_KEY' => @private_key }))

    assert_match(/\[ENCRYPTED\]/, out)
  end

  def test_missing_or_bad_keys
    assert_fails(rubyvault('list', @vault_path), 2, /no key given - use --key PATH or set RUBYVAULT_KEY/)
    assert_fails(rubyvault('list', @vault_path, '--key', path('nope.key')), 1, /key file not found/)
    assert_fails(rubyvault('list', @vault_path, '--key', write_file('junk.key', 'junk')), 1, /is not a valid key file/)

    ec_key = write_file('ec.key', OpenSSL::PKey::EC.generate('prime256v1').to_pem)
    assert_fails(rubyvault('list', @vault_path, '--key', ec_key), 1, /is not an RSA key/)

    small_key = write_file('small.key', OpenSSL::PKey::RSA.generate(2048).private_to_pem)
    assert_fails(rubyvault('list', @vault_path, '--key', small_key), 1, /is a 2048-bit key; RubyVault needs 4096 bits/)
  end

  def test_wrong_private_key
    other = write_file('other.key', OTHER_PRIVATE_KEY.private_to_pem)

    assert_fails(rubyvault('list', @vault_path, '--key', other), 1, /does not belong to this vault/)
  end

  def test_unprotected_key_never_prompts
    assert_success(rubyvault('list', @vault_path, '--key', @private_key))

    assert_empty @prompts
  end

  # --- passphrases --------------------------------------------------------------------

  def test_passphrase_is_asked_for
    out = assert_success(rubyvault('list', @vault_path, '--key', encrypted_private_key, answers: [PASSPHRASE]))

    assert_match(/a\.txt/, out)
    assert_equal ["Passphrase for #{path('protected.key')}: "], @prompts
  end

  def test_passphrase_from_environment
    env = { 'RUBYVAULT_PASSPHRASE' => PASSPHRASE }

    assert_success(rubyvault('list', @vault_path, '--key', encrypted_private_key, env: env))
    assert_empty @prompts
  end

  def test_wrong_passphrase
    assert_fails(rubyvault('list', @vault_path, '--key', encrypted_private_key, answers: ['nope']), 1,
                 /wrong passphrase for .*protected\.key/)
  end

  def test_no_terminal_to_ask_for_the_passphrase
    assert_fails(rubyvault('list', @vault_path, '--key', encrypted_private_key, answers: [nil]), 1,
                 /passphrase-protected, but there is no terminal to ask - set RUBYVAULT_PASSPHRASE/)
  end

  # --- vaults and locking -------------------------------------------------------------

  def test_missing_vault_is_not_created
    missing = path('missing.rvault')

    assert_fails(rubyvault('list', missing, '--key', @private_key), 1, /no such vault/)
    assert_fails(rubyvault('add', missing, path('a.txt'), '--key', @public_key), 1, /no such vault/)
    refute File.exist?(missing)
  end

  def test_empty_file_is_not_a_vault
    empty = write_file('empty.rvault', '')

    assert_fails(rubyvault('info', empty, '--key', @private_key), 1, /is empty - not a vault/)
    assert_equal 0, File.size(empty)
  end

  def test_not_a_vault
    assert_fails(rubyvault('list', write_file('x.rvault', 'NOT A VAULT' * 300), '--key', @public_key), 1,
                 /does not match RubyVault file signature/)
  end

  def test_busy_vault
    holder = RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY)

    assert_fails(rubyvault('list', @vault_path, '--key', @public_key, '--lock-timeout', '0'), 1,
                 /in use by another process .* wait longer with --lock-timeout SECONDS/)
  ensure
    holder&.close
  end

  def test_default_lock_timeout_is_10_seconds
    assert_equal 10, RubyVault::CLI::DEFAULT_LOCK_TIMEOUT
    assert_match(/\(default: 10\)/, assert_success(rubyvault('list', '--help')))
  end

  def test_invalid_lock_timeout
    assert_fails(rubyvault('list', @vault_path, '--key', @public_key, '--lock-timeout', '-1'), 2, /must be 0 or more/)
    assert_fails(rubyvault('list', @vault_path, '--key', @public_key, '--lock-timeout', 'soon'), 2, /invalid argument/)
  end
end
