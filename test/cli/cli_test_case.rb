# frozen_string_literal: true

require_relative '../test_helper'
require 'rubyvault/cli'

# Runs the CLI in-process with captured output. Each test starts with an empty environment
# (so a real RUBYVAULT_KEY can't leak in) and key files for the shared test keys.
class CLITestCase < VaultTestCase
  PASSPHRASE = 'correct horse battery staple'

  def setup
    super
    @private_key = write_file('vault.key', PRIVATE_KEY.private_to_pem)
    @public_key = write_file('vault.pub', PUBLIC_KEY.public_to_pem)
    @prompts = []
  end

  # Returns [exit status, stdout, stderr]. answers: what the user "types" at passphrase prompts.
  def rubyvault(*args, env: {}, answers: [])
    out = StringIO.new
    err = StringIO.new
    pending_answers = answers.dup
    prompt = lambda do |message|
      @prompts << message
      pending_answers.shift
    end

    status = RubyVault::CLI.new(args.map(&:to_s), stdout: out, stderr: err, env: env, prompt: prompt).run
    [status, out.string, err.string]
  end

  def encrypted_private_key
    write_file('protected.key', PRIVATE_KEY.private_to_pem(OpenSSL::Cipher.new('aes-256-cbc'), PASSPHRASE))
  end

  def assert_success(result)
    status, out, err = result
    assert_equal 0, status, "expected success, got #{status}\nstdout: #{out}\nstderr: #{err}"
    out
  end

  # Asserts the exit status and that stderr matches; returns stderr.
  def assert_fails(result, status, message)
    actual_status, out, err = result
    assert_equal status, actual_status, "stdout: #{out}\nstderr: #{err}"
    assert_match message, err
    err
  end
end
