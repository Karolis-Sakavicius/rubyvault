# frozen_string_literal: true

require_relative 'test_helper'

class TestVerify < VaultTestCase
  def setup
    super
    create_vault
  end

  def test_healthy_vault
    add_files(write_file('a.txt', 'a' * 100), write_file('big.bin', OpenSSL::Random.random_bytes(2 * 1024 * 1024 + 5)))

    report = open_vault(&:verify)

    assert report.ok?
    assert_equal 2, report.files_checked
    assert_empty report.damaged
    assert_equal 0, report.uncommitted_bytes
    assert_equal 'All 2 files intact', report.summary
  end

  def test_empty_vault
    report = open_vault(&:verify)

    assert report.ok?
    assert_equal 'All 0 files intact', report.summary
  end

  def test_yields_every_file_with_its_result
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET) # a.txt's contents

    seen = open_vault do |archive|
      results = []
      archive.verify { |file, error| results << [file.name, error&.class] }
      results
    end

    assert_equal [['a.txt', RubyVault::IntegrityError], ['b.txt', nil]], seen
  end

  def test_finds_damaged_contents_that_opening_does_not
    add_files(write_file('a.txt', 'a' * 100), write_file('b.txt', 'b'))
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET + 50)

    open_vault do |archive|
      refute archive.files.first.damaged?, 'opening only checks keys and names'

      report = archive.verify

      refute report.ok?
      assert_equal 2, report.files_checked
      assert_equal [archive.files.first], report.damaged.map(&:first)
      assert_match(/Contents at offset 0 failed authentication/, report.damaged.first.last.message)
      assert_equal '1 of 2 files damaged (offsets 0)', report.summary
    end
  end

  def test_reports_every_kind_of_damage_and_keeps_going
    add_files(write_file('name.txt', 'n'), write_file('contents.txt', 'c' * 10), write_file('ok1.txt', 'ok'))
    add_files(write_file('foreign.txt', 'f'), key: OTHER_PUBLIC_KEY)
    add_files(write_file('ok2.txt', 'ok'))
    name_block, contents_block = block_offsets
    flip_byte(@vault_path, FILE_BLOCKS_START + name_block + NAME_AREA_OFFSET)
    flip_byte(@vault_path, FILE_BLOCKS_START + contents_block + CONTENTS_OFFSET)

    report = open_vault(&:verify)
    offsets = block_offsets

    assert_equal 5, report.files_checked
    assert_equal [offsets[0], offsets[1], offsets[3]], report.damaged.map { |file, _| file.offset }
    report.damaged.each { |_, error| assert_kind_of RubyVault::IntegrityError, error }
  end

  def test_verify_does_not_change_the_vault_or_the_blocks
    add_files(write_file('a.txt', 'a' * 100))
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET)
    before = File.binread(@vault_path)

    open_vault do |archive|
      archive.verify

      refute archive.files.first.damaged?
      assert_equal 'a.txt', archive.files.first.name
    end
    assert_equal before, File.binread(@vault_path)
  end

  def test_reports_uncommitted_bytes_without_counting_them_as_damage
    add_files(write_file('a.txt', 'a'))
    lost = write_file('lost.txt', 'lost' * 100)

    in_child_process do
      RubyVault::FileBlocks.prepend(Module.new do
        def write_committed_length(length) = length.positive? ? exit!(9) : super
      end)
      add_files(lost)
    end

    report = open_vault(&:verify)

    assert report.ok?
    assert_equal 1, report.files_checked
    assert_operator report.uncommitted_bytes, :>, 400
  end

  def test_verify_bang
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))

    assert_predicate open_vault(&:verify!), :ok?

    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET)
    error = assert_raises(RubyVault::IntegrityError) { open_vault(&:verify!) }
    assert_equal '1 of 2 files damaged (offsets 0)', error.message
  end

  def test_single_file
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))
    flip_byte(@vault_path, FILE_BLOCKS_START + CONTENTS_OFFSET)

    open_vault do |archive|
      assert_raises(RubyVault::IntegrityError) { archive.files[0].verify! }
      assert archive.files[1].verify!
    end
  end

  def test_damaged_name_fails_verification_even_if_contents_are_intact
    add_files(write_file('a.txt', 'a'))
    flip_byte(@vault_path, FILE_BLOCKS_START + NAME_AREA_OFFSET)

    open_vault do |archive|
      error = assert_raises(RubyVault::IntegrityError) { archive.files.first.verify! }
      assert_match(/File name at offset 0/, error.message)
    end
  end

  def test_unsaved_files_are_skipped
    add_files(write_file('a.txt', 'a'))

    RubyVault::Archive.open(@vault_path, rsa_pem: PRIVATE_KEY) do |archive|
      pending = archive.add_file(write_file('b.txt', 'b'))

      assert_equal 1, archive.verify.files_checked
      assert_raises(RubyVault::NotCommitted) { pending.verify! }
    end
  end

  def test_requires_the_private_key
    add_files(write_file('a.txt', 'a'))

    open_vault(PUBLIC_KEY) do |archive|
      assert_raises(RubyVault::NoPrivateKey) { archive.verify }
      assert_raises(RubyVault::NoPrivateKey) { archive.files.first.verify! }
    end
  end
end
