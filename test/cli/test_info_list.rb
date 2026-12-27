# frozen_string_literal: true

require_relative 'cli_test_case'

class TestCLIInfoList < CLITestCase
  def setup
    super
    create_vault do |archive|
      archive.metadata.add_metadata(key: 'title', value: 'Photos', encrypt: false)
      archive.metadata.add_metadata(key: 'owner', value: 'me', encrypt: true)
    end
  end

  # --- info ---------------------------------------------------------------------------

  def test_info_with_private_key
    add_files(write_file('a.txt', 'a' * 2048), write_file('b.txt', 'b'))

    out = assert_success(rubyvault('info', @vault_path, '--key', @private_key))

    assert_match(/^Format: +v4$/, out)
    assert_match(/^Key: +SHA256:#{OpenSSL::Digest::SHA256.hexdigest(PUBLIC_KEY.public_to_der)}$/, out)
    assert_match(/^Files: +2 \(2\.0 KB of contents\)$/, out)
    assert_match(/^Damaged: +0 /, out)
    assert_match(/^Metadata: +2 rows, 1 encrypted$/, out)
    assert_match(/^Uncommitted: +0 B$/, out)
    assert_match(/^  title = Photos$/, out)
    assert_match(/^  owner = me  \(encrypted\)$/, out)
  end

  def test_info_with_public_key
    out = assert_success(rubyvault('info', @vault_path, '--key', @public_key))

    assert_match(/^Damaged: +unknown - needs the private key$/, out)
    assert_match(/^  title = Photos$/, out)
    assert_match(/^  \[ENCRYPTED\] = \[ENCRYPTED\]  \(encrypted\)$/, out)
  end

  def test_info_counts_damaged_blocks
    add_files(write_file('a.txt', 'a'))
    append_foreign_block('foreign.txt', 'f')

    assert_match(/^Damaged: +1 /, assert_success(rubyvault('info', @vault_path, '--key', @private_key)))
  end

  def test_info_shows_uncommitted_bytes
    add_files(write_file('a.txt', 'a'))
    in_child_process do
      RubyVault::CommitRecord.prepend(Module.new { def append!(_block) = exit!(9) })
      add_files(write_file('lost.txt', 'lost'))
    end

    out = assert_success(rubyvault('info', @vault_path, '--key', @public_key))

    assert_match(/^Uncommitted: +\d+ B \(left over from an interrupted save; removed by the next save\)$/, out)
  end

  # --- list ---------------------------------------------------------------------------

  def test_list_with_private_key
    a = write_file('a.txt', 'a' * 3000)
    File.utime(Time.at(1_700_000_000), Time.at(1_700_000_000), a)
    add_files(a, write_file('b.txt', 'b'))

    lines = assert_success(rubyvault('list', @vault_path, '--key', @private_key)).lines.map(&:rstrip)

    assert_equal 3, lines.size
    assert_match(/^#  Name +Size  Modified$/, lines[0])
    assert_match(/^1  a\.txt +2\.9 KB  #{Regexp.escape(Time.at(1_700_000_000).strftime('%Y-%m-%d %H:%M'))}$/, lines[1])
    assert_match(/^2  b\.txt +1 B  /, lines[2])
  end

  def test_list_with_public_key
    add_files(write_file('a.txt', 'a'))

    out = assert_success(rubyvault('list', @vault_path, '--key', @public_key))

    assert_match(/^1  \[ENCRYPTED\] /, out)
    assert_match(/Names are encrypted - use the private key to see them\./, out)
  end

  def test_list_shows_damaged_blocks
    add_files(write_file('a.txt', 'a'))
    append_foreign_block('foreign.txt', 'f')

    out = assert_success(rubyvault('list', @vault_path, '--key', @private_key))

    assert_match(/^2  \[DAMAGED\] .* damaged: File key at offset \d+ cannot be decrypted with this private key$/, out)
  end

  def test_list_empty_vault
    assert_equal "No files.\n", assert_success(rubyvault('list', @vault_path, '--key', @private_key))
  end

  def test_names_cannot_send_terminal_escape_sequences
    source = write_file('x', 'x')
    RubyVault::Archive.open(@vault_path, rsa_pem: PUBLIC_KEY) do |archive|
      archive.add_file(source, name: "evil\e[2J\rname\n.txt")
      archive.save!
    end

    out = assert_success(rubyvault('list', @vault_path, '--key', @private_key))

    assert_match(/evil\?\[2J\?name\?\.txt/, out)
    refute_match(/\e/, out)
  end
end
