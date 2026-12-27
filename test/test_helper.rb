# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)

require 'rubyvault'
require 'minitest/autorun'
require 'tmpdir'
require 'fileutils'
require 'stringio'
require 'timeout'

# Base class for all tests: each test gets its own temporary directory, removed afterwards.
class VaultTestCase < Minitest::Test
  # 4096-bit keys take about a second each to generate, so the whole run shares them.
  PRIVATE_KEY = OpenSSL::PKey::RSA.generate(4096)
  PUBLIC_KEY = OpenSSL::PKey::RSA.new(PRIVATE_KEY.public_to_pem)
  OTHER_PRIVATE_KEY = OpenSSL::PKey::RSA.generate(4096)
  OTHER_PUBLIC_KEY = OpenSSL::PKey::RSA.new(OTHER_PRIVATE_KEY.public_to_pem)

  FILE_BLOCKS_START = RubyVault::VaultFile::SECTION_BOUNDARIES[:file_blocks][:start]
  COMMITTED_LENGTH_START = RubyVault::VaultFile::SECTION_BOUNDARIES[:committed_length][:start]

  # Offsets inside a file block (relative to the block's start).
  NAME_AREA_OFFSET = 556
  CONTENTS_OFFSET = RubyVault::FileBlock::HEADER_SIZE

  def setup
    @dir = Dir.mktmpdir('rubyvault-test')
    @vault_path = path('test.rvault')
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def path(name)
    File.join(@dir, name)
  end

  def write_file(name, contents)
    File.binwrite(path(name), contents)
    path(name)
  end

  # Creates a new vault with the private key. The block can add metadata or files before saving.
  def create_vault(vault_path = @vault_path)
    RubyVault::Archive.open(vault_path, rsa_pem: PRIVATE_KEY) do |archive|
      yield archive if block_given?
      archive.save!
    end
  end

  # Adds files the way the server does: public key only.
  def add_files(*paths, key: PUBLIC_KEY, vault_path: @vault_path)
    RubyVault::Archive.open(vault_path, rsa_pem: key) do |archive|
      paths.each { |file| archive.add_file(file) }
      archive.save!
    end
  end

  # A block whose K is padlocked with another key. RubyVault refuses to add files with the wrong
  # key (the key fingerprint), so this copies one in from another vault, the way a buggy or
  # malicious writer could. The chain head isn't updated: such a writer can't know the right one.
  def append_foreign_block(name, contents, vault_path: @vault_path)
    other_vault = path("foreign-#{name}.rvault")
    RubyVault::Archive.open(other_vault, rsa_pem: OTHER_PRIVATE_KEY) do |archive|
      archive.add_file(write_file(name, contents))
      archive.save!
    end
    block = File.binread(other_vault, nil, FILE_BLOCKS_START)
    length = committed_length(vault_path)

    File.open(vault_path, 'r+b') do |file|
      file.pos = FILE_BLOCKS_START + length
      file.write(block)
      file.pos = COMMITTED_LENGTH_START
      file.write([length + block.bytesize].pack('Q<'))
    end
  end

  def open_vault(key = PRIVATE_KEY, vault_path = @vault_path, lock_timeout: nil, &block)
    RubyVault::Archive.open(vault_path, rsa_pem: key, lock_timeout: lock_timeout, &block)
  end

  def contents_of(file_block)
    file_block.extract(StringIO.new(''.b)).string
  end

  def block_offsets(vault_path = @vault_path)
    open_vault(PUBLIC_KEY, vault_path) { |archive| archive.files.map(&:offset) }
  end

  def flip_byte(file, position)
    data = File.binread(file)
    data.setbyte(position, data.getbyte(position) ^ 1)
    File.binwrite(file, data)
  end

  # The owner's seal of a vault (H(0) of its chain), computed independently of Archive.
  def seal_of(vault_path = @vault_path, key: PRIVATE_KEY)
    RubyVault::Seal.origin(key, OpenSSL::Digest::SHA256.digest(File.binread(vault_path, 512, 6)))
  end

  def committed_length(vault_path = @vault_path)
    File.open(vault_path, 'rb') do |file|
      file.pos = COMMITTED_LENGTH_START
      file.read(8).unpack1('Q<')
    end
  end

  # Runs the block in a forked process and returns its exit status. exit! skips at_exit hooks,
  # so the child never runs Minitest itself; calling exit! inside the block simulates a crash
  # (no ensure blocks, no buffers flushed - like kill -9).
  def in_child_process
    skip 'needs fork' unless Process.respond_to?(:fork)

    pid = fork do
      yield
      exit!(0)
    rescue Exception # rubocop:disable Lint/RescueException
      exit!(1)
    end

    Process.wait2(pid).last.exitstatus
  end
end
