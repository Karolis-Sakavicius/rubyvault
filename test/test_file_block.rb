# frozen_string_literal: true

require_relative 'test_helper'

class TestFileBlock < VaultTestCase
  def setup
    super
    create_vault
  end

  # --- adding -------------------------------------------------------------------------

  def test_name_and_mtime_default_to_the_file
    file = write_file('plain.txt', 'plain')
    File.utime(Time.at(1_650_000_000), Time.at(1_650_000_000), file)
    add_files(file)

    open_vault { |archive| assert_equal [['plain.txt', 1_650_000_000]], archive.files.map { |f| [f.name, f.mtime] } }
  end

  def test_name_and_mtime_can_be_overridden
    upload = write_file('RackMultipart20261210-1-abc', 'jpeg bytes') # Rails temp files have random names

    RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do |archive|
      archive.add_file(upload, name: 'Atostogos Nidoje ąčę.jpg', mtime: Time.at(1_700_000_000))
      archive.add_file(upload, name: :as_symbol, mtime: 1_600_000_000)
      archive.save!
    end

    open_vault do |archive|
      assert_equal [['Atostogos Nidoje ąčę.jpg', 1_700_000_000], ['as_symbol', 1_600_000_000]],
                   archive.files.map { |f| [f.name, f.mtime] }
      assert_equal Encoding::UTF_8, archive.files.first.name.encoding
    end
  end

  def test_empty_file
    add_files(write_file('empty', ''))

    open_vault { |archive| assert_equal '', contents_of(archive.files.first) }
  end

  def test_file_larger_than_one_chunk
    data = OpenSSL::Random.random_bytes(RubyVault::FileBlock::CHUNK_SIZE * 2 + 123)
    add_files(write_file('big.bin', data))

    open_vault { |archive| assert_equal data, contents_of(archive.files.first) }
  end

  # --- validation ---------------------------------------------------------------------

  def test_invalid_files_and_names_are_rejected_when_added
    file = write_file('ok.bin', 'ok')
    Dir.mkdir(path('a_directory'))

    invalid = {
      'missing file' => [path('missing.bin'), {}],
      'directory' => [path('a_directory'), {}],
      'empty name' => [file, { name: '' }],
      'invalid UTF-8' => [file, { name: "bad\xFF.jpg".b }],
      'NUL byte' => [file, { name: "a\0b" }],
      '257 bytes' => [file, { name: 'x' * 257 }],
      '258 bytes in 129 characters' => [file, { name: 'ą' * 129 }]
    }

    RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do |archive|
      invalid.each do |label, (filepath, options)|
        assert_raises(ArgumentError, label) { archive.add_file(filepath, **options) }
      end

      assert_empty archive.files, 'rejected files must not be queued'
    end
  end

  def test_names_up_to_256_bytes_are_accepted
    file = write_file('ok.bin', 'ok')

    RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do |archive|
      archive.add_file(file, name: 'x' * 256)
      archive.add_file(file, name: 'ą' * 128)
      archive.save!
    end

    open_vault { |archive| assert_equal ['x' * 256, 'ą' * 128], archive.files.map(&:name) }
  end

  def test_rejected_file_does_not_break_the_session
    file = write_file('ok.bin', 'ok')

    RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do |archive|
      assert_raises(ArgumentError) { archive.add_file(file, name: 'x' * 300) }
      archive.add_file(file)
      archive.save!
    end

    open_vault { |archive| assert_equal ['ok.bin'], archive.files.map(&:name) }
  end

  def test_file_that_changed_size_before_saving_is_rejected
    file = write_file('growing.log', 'short')

    RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do |archive|
      archive.add_file(file)
      File.binwrite(file, 'much longer now')

      assert_raises(IOError) { archive.save! }
    end
  end

  # --- extracting ---------------------------------------------------------------------

  def test_extracting_an_unsaved_block
    RubyVault::Archive.open(@vault_path, rsa_pem: PRIVATE_KEY) do |archive|
      block = archive.add_file(write_file('a.txt', 'a'))

      assert_raises(RubyVault::NotCommitted) { contents_of(block) }
    end
  end

  def test_changed_contents_are_detected_on_extract
    add_files(write_file('a.txt', 'a' * 100))
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET + 50)

    open_vault do |archive|
      refute archive.files.first.damaged?, 'contents are only checked on extract'
      assert_raises(RubyVault::IntegrityError) { contents_of(archive.files.first) }
    end
  end

  # --- damaged blocks -----------------------------------------------------------------

  def test_block_with_damaged_name_does_not_stop_the_vault_from_opening
    add_files(write_file('a.txt', 'aaa'), write_file('b.txt', 'bbb'))
    flip_byte(@vault_path, FILE_BLOCKS_START + NAME_AREA_OFFSET + 10)

    open_vault do |archive|
      damaged, healthy = archive.files

      assert damaged.damaged?
      assert_equal '[DAMAGED]', damaged.name
      assert_kind_of RubyVault::IntegrityError, damaged.damage
      assert_match(/damaged/, damaged.inspect)
      assert_equal 'aaa', contents_of(damaged), 'contents are authenticated separately and still recoverable'

      refute healthy.damaged?
      assert_equal 'b.txt', healthy.name
    end
  end

  def test_block_added_with_another_public_key_is_damaged
    add_files(write_file('mine.txt', 'mine'))
    add_files(write_file('foreign.txt', 'foreign'), key: OTHER_PUBLIC_KEY)
    add_files(write_file('later.txt', 'later'))

    open_vault do |archive|
      assert_equal [false, true, false], archive.files.map(&:damaged?)
      assert_equal %w[mine.txt later.txt], archive.files.reject(&:damaged?).map(&:name)
      assert_raises(RubyVault::IntegrityError) { contents_of(archive.files[1]) }
    end
  end

  def test_damage_is_unknown_with_public_key
    add_files(write_file('a.txt', 'a'))
    flip_byte(@vault_path, FILE_BLOCKS_START + NAME_AREA_OFFSET)

    open_vault(PUBLIC_KEY) do |archive|
      refute archive.files.first.damaged?
      assert_equal '[ENCRYPTED]', archive.files.first.name
    end
  end

  def test_files_can_still_be_added_after_a_damaged_block
    add_files(write_file('a.txt', 'a'))
    flip_byte(@vault_path, FILE_BLOCKS_START + NAME_AREA_OFFSET)
    add_files(write_file('b.txt', 'b'))

    open_vault { |archive| assert_equal %w[[DAMAGED] b.txt], archive.files.map(&:name) }
  end

  def test_broken_block_signature_is_fatal
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))
    flip_byte(@vault_path, FILE_BLOCKS_START + block_offsets.last)

    assert_raises(RubyVault::IntegrityError) { open_vault }
  end
end
