# frozen_string_literal: true

require_relative 'test_helper'

class TestExtractTo < VaultTestCase
  def setup
    super
    create_vault
    @out = path('out')
    Dir.mkdir(@out)
  end

  def test_extracts_with_the_stored_name_and_mtime
    add_named('photo.jpg', 'jpeg bytes', mtime: 1_700_000_000)

    written = extract_all

    assert_equal [File.join(@out, 'photo.jpg')], written
    assert_equal 'jpeg bytes', File.binread(written.first)
    assert_equal 1_700_000_000, File.mtime(written.first).to_i
  end

  def test_extracted_files_are_private_to_their_owner
    add_named('photo.jpg', 'jpeg bytes')

    old_umask = File.umask(0o000) # even with a permissive umask
    written = extract_all
    File.umask(old_umask)

    assert_equal 0o600, File.stat(written.first).mode & 0o777
  ensure
    File.umask(old_umask) if old_umask
  end

  def test_duplicate_names_get_a_number
    3.times { |i| add_named('photo.jpg', "version #{i}") }
    add_named('README', 'no extension')
    add_named('README', 'no extension 2')

    written = extract_all.map { |file| File.basename(file) }

    assert_equal ['photo.jpg', 'photo (1).jpg', 'photo (2).jpg', 'README', 'README (1)'], written
    assert_equal 'version 2', File.binread(File.join(@out, 'photo (2).jpg'))
  end

  def test_existing_files_are_never_overwritten
    File.binwrite(File.join(@out, 'photo.jpg'), 'mine')
    add_named('photo.jpg', 'from vault')

    assert_equal [File.join(@out, 'photo (1).jpg')], extract_all
    assert_equal 'mine', File.binread(File.join(@out, 'photo.jpg'))
  end

  def test_names_cannot_escape_the_directory
    add_named('../../escape.txt', 'a')
    add_named('/etc/passwd', 'b')
    add_named('..', 'c')
    add_named('sub/dir/', 'd')

    written = extract_all

    written.each { |file| assert_equal @out, File.dirname(file) }
    assert_equal ['escape.txt', 'passwd', "file-#{offsets[2]}", 'dir'], written.map { |file| File.basename(file) }
    refute File.exist?(path('escape.txt'))
  end

  def test_names_are_shortened_to_fit_the_filesystem
    add_named('x' * 256, 'ascii')
    add_named('ą' * 128, 'utf-8') # 256 bytes
    add_named("#{'y' * 250}.jpeg", 'with extension')
    add_named("#{'y' * 250}.jpeg", 'with extension again')

    names = extract_all.map { |file| File.basename(file) }

    assert_equal ['x' * 255, 'ą' * 127, "#{'y' * 250}.jpeg", "#{'y' * 246} (1).jpeg"], names
    names.each { |name| assert_operator name.bytesize, :<=, 255 }
  end

  def test_block_with_damaged_name_is_extracted_under_a_placeholder_name
    add_named('a.txt', 'still fine')
    flip_byte(@vault_path, FILE_BLOCKS_START + NAME_AREA_OFFSET)

    assert_equal [File.join(@out, 'damaged-block-0')], extract_all
    assert_equal 'still fine', File.binread(File.join(@out, 'damaged-block-0'))
  end

  def test_damaged_contents_leave_nothing_behind
    add_named('a.txt', 'a' * 100)
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET + 50)

    assert_raises(RubyVault::IntegrityError) { extract_all }
    assert_empty Dir.children(@out)
  end

  def test_block_added_with_another_public_key_leaves_nothing_behind
    add_files(write_file('foreign.txt', 'foreign'), key: OTHER_PUBLIC_KEY)

    assert_raises(RubyVault::IntegrityError) { extract_all }
    assert_empty Dir.children(@out)
  end

  def test_public_key_cannot_extract
    add_named('a.txt', 'a')

    open_vault(PUBLIC_KEY) do |archive|
      assert_raises(RubyVault::NoPrivateKey) { archive.files.first.extract_to(@out) }
    end
    assert_empty Dir.children(@out)
  end

  def test_unsaved_block_cannot_be_extracted
    RubyVault::Archive.open(@vault_path, rsa_pem: PRIVATE_KEY) do |archive|
      block = archive.add_file(write_file('a.txt', 'a'))

      assert_raises(RubyVault::NotCommitted) { block.extract_to(@out) }
    end
    assert_empty Dir.children(@out)
  end

  def test_target_must_be_an_existing_directory
    add_named('a.txt', 'a')

    open_vault do |archive|
      assert_raises(ArgumentError) { archive.files.first.extract_to(path('missing')) }
      assert_raises(ArgumentError) { archive.files.first.extract_to(write_file('a_file', '')) }
    end
  end

  private

  def add_named(name, contents, mtime: nil)
    source = write_file('source', contents)

    RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do |archive|
      archive.add_file(source, name: name, mtime: mtime)
      archive.save!
    end
  end

  def extract_all
    open_vault { |archive| archive.files.map { |file| file.extract_to(@out) } }
  end

  def offsets
    block_offsets
  end
end
