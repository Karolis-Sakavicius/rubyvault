# frozen_string_literal: true

require_relative 'test_helper'

# Saves interrupted at various points (simulated with exit! in a child process) must never
# leave a vault that refuses to open or loses files that were already committed.
class TestCrashSafety < VaultTestCase
  def setup
    super
    create_vault
    add_files(write_file('first.txt', 'first'))
  end

  def test_new_vault_without_files_is_just_the_header
    empty_vault = path('empty.rvault')
    create_vault(empty_vault) { |archive| archive.metadata.add_metadata(key: 'k', value: 'v', encrypt: true) }

    assert_equal FILE_BLOCKS_START, File.size(empty_vault)
    assert_equal 0, committed_length(empty_vault)
    assert_empty open_vault(PRIVATE_KEY, empty_vault, &:files)
  end

  def test_committed_length_matches_the_file
    assert_equal File.size(@vault_path) - FILE_BLOCKS_START, committed_length
  end

  def test_crash_before_the_marker_moves_leaves_the_old_vault
    size_before = File.size(@vault_path)
    second = write_file('second.txt', 'second')

    status = in_child_process do
      crash_when_committing
      add_files(second)
    end

    assert_equal 9, status
    assert_operator File.size(@vault_path), :>, size_before, 'the block was written...'
    assert_equal size_before - FILE_BLOCKS_START, committed_length, '...but never committed'
    assert_equal ['first.txt'], names
  end

  def test_next_save_discards_the_uncommitted_tail
    in_child_process do
      crash_when_committing
      add_files(write_file('lost.txt', 'lost'))
    end

    add_files(write_file('second.txt', 'second'))

    assert_equal %w[first.txt second.txt], names
    assert_equal File.size(@vault_path) - FILE_BLOCKS_START, committed_length
    open_vault { |archive| assert_equal 'second', contents_of(archive.files.last) }
  end

  def test_crash_while_writing_contents
    big = write_file('big.bin', OpenSSL::Random.random_bytes(RubyVault::FileBlock::CHUNK_SIZE * 3))

    status = in_child_process do
      writes = 0
      RubyVault::VaultFile.prepend(Module.new do
        define_method(:write_to) do |section, *args, **kwargs|
          exit!(9) if section == :file_blocks && (writes += 1) > 2 # header + first chunk, then die
          super(section, *args, **kwargs)
        end
      end)
      add_files(big)
    end

    assert_equal 9, status
    assert_equal ['first.txt'], names
  end

  def test_crash_in_a_multi_file_save_keeps_the_finished_files
    files = %w[b c d].map { |name| write_file("#{name}.txt", name * 10) }

    in_child_process do
      calls = 0
      RubyVault::FileBlock.prepend(Module.new do
        define_method(:commit_changes!) { (calls += 1) == 3 ? exit!(9) : super() }
      end)
      add_files(*files)
    end

    assert_equal %w[first.txt b.txt c.txt], names
  end

  def test_missing_committed_data_is_reported
    File.truncate(@vault_path, File.size(@vault_path) - 10)

    error = assert_raises(RubyVault::TruncatedBlock) { open_vault }
    assert_match(/missing 10 bytes/, error.message)
  end

  private

  def names
    open_vault { |archive| archive.files.map(&:name) }
  end

  # Dies right before a block is marked as committed (after it was fully written and synced).
  def crash_when_committing
    RubyVault::FileBlocks.prepend(Module.new do
      def write_committed_length(length) = length.positive? ? exit!(9) : super
    end)
  end
end
