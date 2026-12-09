# frozen_string_literal: true

require_relative 'test_helper'

class TestLocking < VaultTestCase
  WORKERS = 6

  def setup
    super
    @inputs = WORKERS.times.map { |i| write_file("in#{i}.bin", "file #{i} " * (2000 + i)) }
  end

  def test_concurrent_processes_do_not_overwrite_each_other
    skip 'needs fork' unless Process.respond_to?(:fork)
    create_vault

    statuses = run_concurrently { |input| add_files(input) }

    assert_equal [0] * WORKERS, statuses
    assert_all_inputs_stored
  end

  def test_concurrent_processes_creating_the_same_new_vault
    skip 'needs fork' unless Process.respond_to?(:fork)

    statuses = run_concurrently do |input|
      RubyVault::Archive.open(@vault_path, rsa_pem: PRIVATE_KEY) do |archive|
        archive.add_file(input)
        archive.save!
      end
    end

    assert_equal [0] * WORKERS, statuses
    assert_all_inputs_stored
  end

  def test_concurrent_threads
    create_vault

    Timeout.timeout(60) do
      @inputs.map { |input| Thread.new { add_files(input) } }.each(&:join)
    end

    assert_all_inputs_stored
  end

  def test_second_open_waits_for_the_first
    skip 'needs fork' unless Process.respond_to?(:fork)
    create_vault
    reader, writer = IO.pipe

    pid = fork do
      RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do
        writer.write('locked')
        sleep 1
      end
      exit!(0)
    end
    reader.read(6) # wait until the child holds the lock

    started = Time.now
    open_vault(PUBLIC_KEY) {}
    Process.wait(pid)

    assert_operator Time.now - started, :>=, 0.7
  end

  def test_failed_open_releases_the_lock_and_the_file
    File.binwrite(@vault_path, 'NOT A VAULT' * 300)
    handles_before = open_handles

    Timeout.timeout(5) do
      2.times { assert_raises(RubyVault::SignatureMismatchError) { open_vault } }
    end

    assert_equal handles_before, open_handles if handles_before
  end

  private

  # Runs the block for every input in its own process, all starting at the same moment.
  def run_concurrently
    reader, writer = IO.pipe

    pids = @inputs.map do |input|
      fork do
        reader.read(1) # wait for the start signal
        yield input
        exit!(0)
      rescue Exception # rubocop:disable Lint/RescueException
        exit!(1)
      end
    end

    writer.write('x' * WORKERS)
    writer.close
    pids.map { |pid| Process.wait2(pid).last.exitstatus }
  end

  def assert_all_inputs_stored
    stored = open_vault { |archive| archive.files.to_h { |file| [file.name, contents_of(file)] } }

    assert_equal @inputs.to_h { |input| [File.basename(input), File.binread(input)] }, stored
  end

  def open_handles
    Dir.children('/proc/self/fd').size if Dir.exist?('/proc/self/fd')
  end
end
