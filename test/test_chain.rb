# frozen_string_literal: true

require_relative 'test_helper'

# The chain head (bytes 2024-2039) is re-wrapped by every save. Only the private key can unwrap
# it, so removing, reordering or replacing saved blocks is caught by verify.
class TestChain < VaultTestCase
  CHAIN_HEAD_START = RubyVault::VaultFile::SECTION_BOUNDARIES[:chain_head][:start]

  def setup
    super
    create_vault
  end

  # --- the primitive ---------------------------------------------------------------------

  def test_unwrap_undoes_wrap
    key = OpenSSL::Random.random_bytes(32)
    head = OpenSSL::Random.random_bytes(16)

    wrapped = RubyVault::Chain.wrap(key, head)

    assert_equal 16, wrapped.bytesize
    refute_equal head, wrapped
    assert_equal head, RubyVault::Chain.unwrap(key, wrapped)
  end

  def test_layers_do_not_commute
    a = OpenSSL::Random.random_bytes(32)
    b = OpenSSL::Random.random_bytes(32)
    origin = OpenSSL::Random.random_bytes(16)

    refute_equal RubyVault::Chain.wrap(b, RubyVault::Chain.wrap(a, origin)),
                 RubyVault::Chain.wrap(a, RubyVault::Chain.wrap(b, origin))
  end

  # --- writing ---------------------------------------------------------------------------

  def test_new_vault_starts_at_the_seal
    assert_equal seal_of, chain_head
    assert_equal :intact, open_vault(&:verify).chain
  end

  def test_every_saved_block_wraps_the_head_once
    heads = [chain_head]
    3.times do |i|
      add_files(write_file("#{i}.txt", i.to_s))
      heads << chain_head
    end

    assert_equal 4, heads.uniq.size, 'each save changes the head'

    open_vault do |archive|
      head = heads.last
      archive.files.reverse_each { |file| head = RubyVault::Chain.unwrap(file.chain_key, head) }
      assert_equal seal_of, head
    end
  end

  def test_several_files_in_one_save
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'), write_file('c.txt', 'c'))

    assert_chain :intact
  end

  def test_writers_with_only_the_public_key_keep_the_chain_intact
    add_files(write_file('a.txt', 'a'))
    add_files(write_file('b.txt', 'b'), key: PUBLIC_KEY)
    open_vault(PUBLIC_KEY) do |archive|
      archive.add_file(write_file('c.txt', 'c'))
      archive.save!
      archive.add_file(write_file('d.txt', 'd')) # a second save from the same Archive
      archive.save!
    end

    report = open_vault(&:verify)
    assert_equal 4, report.files_checked
    assert_equal :intact, report.chain
    assert report.ok?
  end

  def test_unsaved_files_are_not_part_of_the_chain
    add_files(write_file('a.txt', 'a'))

    open_vault do |archive|
      archive.add_file(write_file('b.txt', 'b'))
      assert_equal :intact, archive.verify.chain
    end
  end

  def test_file_blocks_are_not_written_without_someone_to_commit_them
    length = committed_length
    vault_file = RubyVault::VaultFile.new(@vault_path)
    blocks = RubyVault::FileBlocks.new(vault_file, PUBLIC_KEY, committed_length: length)
    blocks.add(write_file('a.txt', 'a'))

    assert_raises(ArgumentError) { blocks.commit_changes! }
    assert_equal FILE_BLOCKS_START, File.size(@vault_path), 'nothing was written'
  ensure
    vault_file&.close
  end

  def test_crash_before_the_commit_record_keeps_the_old_head
    add_files(write_file('a.txt', 'a'))
    head_before = chain_head

    in_child_process do
      RubyVault::CommitRecord.prepend(Module.new { def append!(_block) = exit!(9) })
      add_files(write_file('lost.txt', 'lost'))
    end

    assert_equal head_before, chain_head
    assert_chain :intact

    add_files(write_file('b.txt', 'b')) # the next save cuts the tail off and continues the chain
    assert_chain :intact
  end

  # --- tampering -------------------------------------------------------------------------

  def test_removing_the_newest_file_is_detected
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))

    rewrite_blocks { |blocks| blocks[0...-1] }

    assert_chain :tampered
  end

  def test_removing_a_middle_file_is_detected
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'bb'), write_file('c.txt', 'ccc'))

    rewrite_blocks { |blocks| [blocks[0], blocks[2]] }

    assert_chain :tampered
  end

  def test_removing_every_file_is_detected
    add_files(write_file('a.txt', 'a'))

    rewrite_blocks { [] }

    assert_chain :tampered
  end

  def test_reordering_files_is_detected
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))

    rewrite_blocks(&:reverse)

    assert_chain :tampered
  end

  def test_replacing_a_file_is_detected
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))
    other_vault = path('other.rvault')
    create_vault(other_vault) { |archive| archive.add_file(write_file('evil.txt', 'b')) }
    evil_block = File.binread(other_vault, nil, FILE_BLOCKS_START)

    rewrite_blocks { |blocks| [blocks[0], evil_block] }

    assert_chain :tampered
  end

  def test_changing_the_head_is_detected
    add_files(write_file('a.txt', 'a'))

    flip_byte(@vault_path, CHAIN_HEAD_START + 5)

    assert_chain :tampered
  end

  def test_verify_bang_raises_tampered
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))
    rewrite_blocks { |blocks| blocks[0...-1] }

    error = assert_raises(RubyVault::Tampered) { open_vault(&:verify!) }
    assert_kind_of RubyVault::IntegrityError, error, 'existing rescue IntegrityError code still catches it'
    assert_equal 'All 1 file intact; chain broken: files were removed, reordered or replaced, ' \
                 'or the vault was not created with this key', error.message
  end

  # --- damage ----------------------------------------------------------------------------

  def test_damaged_contents_keep_the_chain_checkable
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'))
    flip_byte(@vault_path, FILE_BLOCKS_START + block_offsets[0] + CONTENTS_OFFSET)

    report = open_vault(&:verify)

    assert_equal :intact, report.chain
    assert_equal 1, report.damaged.size
    refute report.ok?
  end

  def test_unreadable_key_makes_the_chain_unverifiable
    add_files(write_file('a.txt', 'a'), write_file('b.txt', 'b'), write_file('c.txt', 'c'))
    offsets = block_offsets
    flip_byte(@vault_path, FILE_BLOCKS_START + offsets[1] + 100) # b.txt's padlocked K

    report = open_vault(&:verify)

    assert_equal :unverifiable, report.chain
    assert_equal offsets[1], report.chain_break.offset
    refute report.ok?
    refute report.tampered?
    assert_match(/chain can't be checked past the file at offset #{offsets[1]}/, report.summary)
    assert_raises(RubyVault::IntegrityError) { open_vault(&:verify!) }
  end

  def test_file_added_with_another_key_makes_the_chain_unverifiable
    add_files(write_file('a.txt', 'a'))
    add_files(write_file('foreign.txt', 'f'), key: OTHER_PUBLIC_KEY)

    assert_chain :unverifiable
  end

  private

  def chain_head
    File.binread(@vault_path, 16, CHAIN_HEAD_START)
  end

  def assert_chain(expected)
    assert_equal expected, open_vault(&:verify).chain
  end

  # What an attacker without the private key can do: cut, move or swap whole blocks and fix up
  # the committed length to match. The chain head stays as it was - they can't compute another.
  def rewrite_blocks
    data = File.binread(@vault_path)
    ends = block_offsets[1..] + [committed_length]
    blocks = block_offsets.zip(ends).map { |from, to| data.byteslice(FILE_BLOCKS_START + from, to - from) }

    body = yield(blocks).join
    header = data.byteslice(0, COMMITTED_LENGTH_START) + [body.bytesize].pack('Q<')
    File.binwrite(@vault_path, header + body)
  end
end
