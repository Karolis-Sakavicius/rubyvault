# frozen_string_literal: true

require_relative 'cli_test_case'

class TestCLICreateAdd < CLITestCase
  # --- create -------------------------------------------------------------------------

  def test_create_with_metadata
    out = assert_success(rubyvault('create', @vault_path, '--key', @private_key,
                                   '--meta', 'title=Holiday photos', '--secret-meta', 'owner=me=myself'))

    assert_equal "Created #{@vault_path}\n", out
    rows = open_vault { |archive| archive.metadata.to_a.map { |row| [row[:key], row[:value], row[:encrypted]] } }
    assert_equal [['title', 'Holiday photos', false], ['owner', 'me=myself', true]], rows
  end

  def test_create_plain_vault
    assert_success(rubyvault('create', @vault_path, '--key', @private_key))

    assert_empty open_vault(&:files)
  end

  def test_create_never_overwrites
    create_vault
    add_files(write_file('a.txt', 'a'))
    before = File.binread(@vault_path)

    assert_fails(rubyvault('create', @vault_path, '--key', @private_key), 1, /already exists/)
    assert_equal before, File.binread(@vault_path)
  end

  def test_create_needs_the_private_key
    assert_fails(rubyvault('create', @vault_path, '--key', @public_key), 1, /needs the private key/)
    refute File.exist?(@vault_path)
  end

  def test_create_with_bad_metadata
    assert_fails(rubyvault('create', @vault_path, '--key', @private_key, '--meta', 'no-equals-sign'), 2,
                 /must look like KEY=VALUE/)
    assert_fails(rubyvault('create', @vault_path, '--key', @private_key, '--meta', '=value'), 2, /must look like KEY=VALUE/)
    assert_fails(rubyvault('create', @vault_path, '--key', @private_key, '--meta', "k=#{'v' * 256}"), 1,
                 /metadata 'k': key\/value max 255 bytes/)
    refute File.exist?(@vault_path), 'no half-made vault left behind'
  end

  def test_create_with_too_much_metadata_leaves_nothing_behind
    rows = 6.times.flat_map { |i| ['--secret-meta', "k#{i}=#{'v' * 255}"] }

    assert_fails(rubyvault('create', @vault_path, '--key', @private_key, *rows), 1, /surpass 1440 bytes/)
    refute File.exist?(@vault_path)
  end

  # --- add ----------------------------------------------------------------------------

  def test_add_files_with_public_key
    create_vault
    files = [write_file('a.txt', 'a' * 2048), write_file('b.txt', 'b')]

    out = assert_success(rubyvault('add', @vault_path, *files, '--key', @public_key))

    assert_equal "Added #{files[0]} (2.0 KB)\nAdded #{files[1]} (1 B)\n2 files added to #{@vault_path}\n", out
    open_vault do |archive|
      assert_equal %w[a.txt b.txt], archive.files.map(&:name)
      assert_equal 'b', contents_of(archive.files.last)
    end
  end

  def test_add_refuses_the_public_key_of_another_vault
    create_vault
    other = write_file('other.pub', OTHER_PUBLIC_KEY.public_to_pem)

    assert_fails(rubyvault('add', @vault_path, write_file('x.txt', 'x'), '--key', other), 1, /does not belong to this vault/)
    assert_empty open_vault(&:files)
  end

  def test_add_with_a_name
    create_vault
    upload = write_file('RackMultipart-x7f3', 'jpeg')

    out = assert_success(rubyvault('add', @vault_path, upload, '--name', 'Nida beach.jpg', '--key', @public_key))

    assert_match(/Added .*RackMultipart-x7f3 as Nida beach\.jpg/, out)
    assert_equal ['Nida beach.jpg'], open_vault { |archive| archive.files.map(&:name) }
  end

  def test_name_only_with_a_single_file
    create_vault

    assert_fails(rubyvault('add', @vault_path, write_file('a', 'a'), write_file('b', 'b'), '--name', 'x', '--key', @public_key),
                 2, /--name can only be used with a single file/)
  end

  def test_one_bad_file_adds_nothing
    create_vault
    good = write_file('good.txt', 'good')

    assert_fails(rubyvault('add', @vault_path, good, path('missing.txt'), '--key', @public_key), 1,
                 /can't add .*missing\.txt: .*is not a regular file/)
    assert_empty open_vault(&:files)
  end

  def test_add_needs_files
    create_vault

    assert_fails(rubyvault('add', @vault_path, '--key', @public_key), 2, /wrong number of arguments/)
  end
end
