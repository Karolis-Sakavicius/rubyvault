# frozen_string_literal: true

require_relative 'cli_test_case'
require 'open3'
require 'rbconfig'

# Runs the real exe/rubyvault in a subprocess - everything else tests RubyVault::CLI in-process.
class TestExecutable < CLITestCase
  EXE = File.expand_path('../../exe/rubyvault', __dir__)

  def test_executable_bit
    assert File.executable?(EXE)
  end

  def test_runs_and_returns_exit_status
    create_vault
    add_files(write_file('a.txt', 'a'))

    out, err, status = Open3.capture3(RbConfig.ruby, EXE, 'list', @vault_path, '--key', @private_key)
    assert status.success?, err
    assert_match(/1  a\.txt/, out)

    _, err, status = Open3.capture3(RbConfig.ruby, EXE, 'bogus')
    assert_equal 2, status.exitstatus
    assert_match(/unknown command/, err)
  end

  def test_the_library_does_not_load_the_cli
    out, err, status = Open3.capture3(RbConfig.ruby, '-I', File.expand_path('../../lib', __dir__), '-e',
                                      'require "rubyvault"; print defined?(RubyVault::CLI).inspect')

    assert status.success?, err
    assert_equal 'nil', out
  end
end
