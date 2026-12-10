# frozen_string_literal: true

require_relative 'cli_test_case'

class TestCLIExtractVerify < CLITestCase
  def setup
    super
    create_vault
    add_files(write_file('a.txt', 'aaa'), write_file('b.txt', 'bbb'), write_file('c.txt', 'ccc'))
    @out = path('restored')
  end

  # --- extract ------------------------------------------------------------------------

  def test_extract_everything
    out = assert_success(rubyvault('extract', @vault_path, @out, '--key', @private_key))

    assert_equal %w[a.txt b.txt c.txt], Dir.children(@out).sort
    assert_equal 'bbb', File.binread(File.join(@out, 'b.txt'))
    assert_match(/^  ok       #1 a\.txt -> #{Regexp.escape(File.join(@out, 'a.txt'))}$/, out)
    assert_match(/^Extracted 3 files$/, out)
  end

  def test_extract_selected_numbers
    out = assert_success(rubyvault('extract', @vault_path, @out, '3', '1', '3', '--key', @private_key))

    assert_equal %w[a.txt c.txt], Dir.children(@out).sort
    assert_match(/^Extracted 2 files$/, out)
  end

  def test_extract_creates_the_directory
    nested = File.join(@out, 'deeper', 'still')

    assert_success(rubyvault('extract', @vault_path, nested, '2', '--key', @private_key))
    assert_equal ['b.txt'], Dir.children(nested)
  end

  def test_extract_bad_numbers
    assert_fails(rubyvault('extract', @vault_path, @out, '4', '--key', @private_key), 2, /no file #4 - the vault has 3 files/)
    assert_fails(rubyvault('extract', @vault_path, @out, '0', '--key', @private_key), 2, /'0' is not a file number/)
    assert_fails(rubyvault('extract', @vault_path, @out, 'a.txt', '--key', @private_key), 2, /'a\.txt' is not a file number/)
    refute Dir.exist?(@out)
  end

  def test_extract_skips_damaged_files_and_exits_with_1
    flip_byte(@vault_path, FILE_BLOCKS_START + block_offsets[1] + CONTENTS_OFFSET)

    status, out, = rubyvault('extract', @vault_path, @out, '--key', @private_key)

    assert_equal 1, status
    assert_equal %w[a.txt c.txt], Dir.children(@out).sort
    assert_match(/^  DAMAGED  #2 b\.txt: Contents at offset \d+ failed authentication$/, out)
    assert_match(/^Extracted 2 files, 1 damaged and skipped \(#2\)$/, out)
  end

  def test_extract_needs_the_private_key
    assert_fails(rubyvault('extract', @vault_path, @out, '--key', @public_key), 1, /needs the private key/)
    refute Dir.exist?(@out)
  end

  # --- verify -------------------------------------------------------------------------

  def test_verify_healthy_vault
    assert_equal "All 3 files intact\n", assert_success(rubyvault('verify', @vault_path, '--key', @private_key))
  end

  def test_verify_verbose_lists_every_file
    out = assert_success(rubyvault('verify', @vault_path, '--key', @private_key, '--verbose'))

    assert_equal ['  ok       #1 a.txt', '  ok       #2 b.txt', '  ok       #3 c.txt', 'All 3 files intact'], out.lines.map(&:chomp)
  end

  def test_verify_damaged_vault
    offsets = block_offsets
    flip_byte(@vault_path, FILE_BLOCKS_START + offsets[0] + CONTENTS_OFFSET)
    flip_byte(@vault_path, FILE_BLOCKS_START + offsets[2] + NAME_AREA_OFFSET)

    status, out, = rubyvault('verify', @vault_path, '--key', @private_key)

    assert_equal 1, status
    assert_equal [
      "  DAMAGED  #1 a.txt: Contents at offset #{offsets[0]} failed authentication",
      "  DAMAGED  #3 [DAMAGED]: File name at offset #{offsets[2]} failed authentication",
      '2 of 3 files damaged (#1, #3)'
    ], out.lines.map(&:chomp)
  end

  def test_verify_mentions_uncommitted_bytes
    in_child_process do
      RubyVault::FileBlocks.prepend(Module.new { def write_committed_length(length) = length.positive? ? exit!(9) : super })
      add_files(write_file('lost.txt', 'lost'))
    end

    out = assert_success(rubyvault('verify', @vault_path, '--key', @private_key))

    assert_match(/^Note: \d+ B left over from an interrupted save \(not part of the vault; removed by the next save\)\.$/, out)
  end

  def test_verify_needs_the_private_key
    assert_fails(rubyvault('verify', @vault_path, '--key', @public_key), 1, /needs the private key/)
  end
end
