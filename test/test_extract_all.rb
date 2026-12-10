# frozen_string_literal: true

require_relative 'test_helper'

class TestExtractAll < VaultTestCase
  def setup
    super
    create_vault
    @out = path('out')
    Dir.mkdir(@out)
  end

  def test_extracts_every_file
    add_files(write_file('a.txt', 'aaa'), write_file('b.txt', 'bbb'))

    report = open_vault { |archive| archive.extract_all(@out) }

    assert report.ok?
    assert_equal 'Extracted 2 files', report.summary
    assert_equal [%w[a.txt aaa], %w[b.txt bbb]], report.written.map { |file, path| [file.name, File.binread(path)] }
    assert_equal [File.join(@out, 'a.txt'), File.join(@out, 'b.txt')], report.written.map(&:last)
    assert_empty report.failed
  end

  def test_empty_vault
    report = open_vault { |archive| archive.extract_all(@out) }

    assert report.ok?
    assert_equal 'Extracted 0 files', report.summary
    assert_empty Dir.children(@out)
  end

  def test_yields_every_file_with_its_path_or_error
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET) # a.txt's contents

    seen = open_vault do |archive|
      results = []
      archive.extract_all(@out) { |file, result| results << [file.name, result.is_a?(Exception) ? result.class : result] }
      results
    end

    assert_equal [['a.txt', RubyVault::IntegrityError], ['b.txt', File.join(@out, 'b.txt')]], seen
  end

  def test_damaged_files_are_skipped_and_extraction_continues
    add_files(write_file('contents.txt', 'c' * 10), write_file('ok1.txt', 'ok1'))
    add_files(write_file('foreign.txt', 'f'), key: OTHER_PUBLIC_KEY)
    add_files(write_file('ok2.txt', 'ok2'))
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET)
    offsets = block_offsets

    report = open_vault { |archive| archive.extract_all(@out) }

    refute report.ok?
    assert_equal %w[ok1.txt ok2.txt], Dir.children(@out).sort, 'no partial or temporary files'
    assert_equal [offsets[0], offsets[2]], report.failed.map { |file, _| file.offset }
    report.failed.each { |_, error| assert_kind_of RubyVault::IntegrityError, error }
    assert_equal "Extracted 2 files, 2 damaged and skipped (offsets #{offsets[0]}, #{offsets[2]})", report.summary
  end

  def test_block_with_only_a_damaged_name_is_written
    add_files(write_file('a.txt', 'still fine'))
    flip_byte(@vault_path, FILE_BLOCKS_START + NAME_AREA_OFFSET)

    report = open_vault { |archive| archive.extract_all(@out) }

    assert report.ok?
    assert_equal ['damaged-block-0'], Dir.children(@out)
    assert report.written.first.first.damaged?
  end

  def test_duplicate_names_are_numbered
    file = write_file('photo.jpg', 'x')
    add_files(file, file)

    report = open_vault { |archive| archive.extract_all(@out) }

    assert_equal ['photo.jpg', 'photo (1).jpg'], report.written.map { |_, path| File.basename(path) }
  end

  def test_unsaved_files_are_skipped
    add_files(write_file('a.txt', 'a'))

    RubyVault::Archive.open(@vault_path, rsa_pem: PRIVATE_KEY) do |archive|
      archive.add_file(write_file('b.txt', 'b'))

      assert_equal ['a.txt'], archive.extract_all(@out).written.map { |file, _| file.name }
    end
  end

  def test_filesystem_errors_stop_extraction
    skip 'root ignores directory permissions' if Process.uid.zero?
    add_files(write_file('a.txt', 'a'))
    File.chmod(0o500, @out) # not writable

    assert_raises(Errno::EACCES) { open_vault { |archive| archive.extract_all(@out) } }
  ensure
    File.chmod(0o700, @out)
  end

  def test_only_selected_files
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'), write_file('c.txt', 'c'))

    report = open_vault { |archive| archive.extract_all(@out, files: archive.files.values_at(2, 0)) }

    assert_equal %w[c.txt a.txt], report.written.map { |file, _| file.name }
    assert_equal %w[a.txt c.txt], Dir.children(@out).sort
  end

  def test_selected_files_must_be_saved_files_of_this_vault
    add_files(write_file('a.txt', 'a'))

    RubyVault::Archive.open(@vault_path, rsa_pem: PRIVATE_KEY) do |archive|
      pending = archive.add_file(write_file('b.txt', 'b'))

      assert_raises(ArgumentError) { archive.extract_all(@out, files: [pending]) }
    end
    assert_empty Dir.children(@out)
  end

  def test_requires_the_private_key
    add_files(write_file('a.txt', 'a'))

    open_vault(PUBLIC_KEY) do |archive|
      assert_raises(RubyVault::NoPrivateKey) { archive.extract_all(@out) }
    end
    assert_empty Dir.children(@out)
  end

  def test_target_must_be_an_existing_directory
    open_vault do |archive|
      assert_raises(ArgumentError) { archive.extract_all(path('missing')) }
    end
  end
end
