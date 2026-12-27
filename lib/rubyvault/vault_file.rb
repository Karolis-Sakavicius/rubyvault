require_relative 'errors'

module RubyVault
  class VaultFile
    SECTION_BOUNDARIES = {
      header: {start: 0, end: 2047},
      signature: {start: 0, end: 3},
      version: {start: 4, end: 4},
      flags: {start: 5, end: 5},
      metadata_key: {start: 6, end: 517},
      key_fingerprint: {start: 518, end: 549},
      metadata_length: {start: 550, end: 551},
      metadata: {start: 552, end: 2023},
      chain_head: {start: 2024, end: 2039},
      committed_length: {start: 2040, end: 2047},
      commit_record: {start: 2024, end: 2047}, # chain head + committed length, written together
      file_blocks: {start: 2048}
    }.freeze

    TYPES = {
      uint8_t: {directive: 'C', length: 1},
      uint16_t: {directive: 'S<', length: 2},
      uint32_t: {directive: 'L<', length: 4},
      uint64_t: {directive: 'Q<', length: 8}
    }.freeze

    TYPES.each do |type|
      define_method "read_#{type.first}" do
        read(type.last[:length]).unpack(type.last[:directive]).first
      end
    end

    TYPES.each do |type|
      define_method "write_#{type.first}" do |data|
        self << [data].pack(type.last[:directive])
      end
    end

    TYPES.each do |type|
      define_method "read_#{type.first}_from_section" do |section, position: 0|
        data = nil

        lock_into(section) do
          move_to position
          data = send("read_#{type.first}")
        end

        data
      end
    end

    TYPES.each do |type|
      define_method "write_#{type.first}_to_section" do |section, data, position: 0|
        lock_into(section) do
          move_to position
          self << [data].pack(type.last[:directive])
        end
      end
    end

    LOCK_POLL_INTERVAL = 0.05

    def initialize(filepath, lock_timeout: nil)
      unless lock_timeout.nil? || (lock_timeout.is_a?(Numeric) && lock_timeout >= 0)
        raise ArgumentError, "lock_timeout must be nil or a number of seconds >= 0"
      end

      @current_section = nil

      @file = File.open(filepath, File::RDWR | File::CREAT, binmode: true)
      lock!(lock_timeout)

      verify_signature! unless empty?
    rescue
      @file&.close # also releases the lock
      raise
    end

    def flush
      @file.flush
    end

    def sync
      @file.flush
      @file.fsync
    end

    def truncate(size)
      @file.flush
      @file.truncate(size)
    end

    # Restricts reads/writes/moves to one section for the duration of the block.
    # Returns the block's value. The previous section is restored even if the block
    # raises, so an error can't leave the file "unlocked" or locked to the wrong section.
    def lock_into(section)
      previous_section = @current_section
      @current_section = section
      @file.pos = SECTION_BOUNDARIES[section][:start]

      yield
    ensure
      @current_section = previous_section
    end

    def read_from(section, bytes, position: 0)
      data = nil

      lock_into(section) do
        move_to position
        data = read(bytes)
      end

      data
    end

    def write_to(section, data, position: 0)
      lock_into(section) do
        move_to position
        self << data
      end
    end

    def read(bytes)
      raise OutOfBoundsReadError.new(requested_read_length: bytes) unless @current_section

      if @file.pos - 1 + bytes > end_boundary
        raise OutOfBoundsReadError.new(
          current_section: @current_section,
          current_location: @file.pos,
          requested_read_length: bytes,
          section_start_boundary: start_boundary,
          section_end_boundary: end_boundary
        )
      end

      @file.read(bytes)
    end

    def <<(data)
      raise OutOfBoundsWriteError.new(data: data) unless @current_section

      ensure_integrity!(data)
      @file << data
    end

    def move_to(relative_location)
      raise OutOfBoundsMoveError.new(requested_move_location: relative_location) unless @current_section

      absolute_location = start_boundary + relative_location

      if absolute_location < start_boundary || absolute_location > end_boundary
        raise OutOfBoundsMoveError.new(
          requested_move_location: relative_location,
          current_section: @current_section.to_s,
          section_start_boundary: start_boundary,
          section_end_boundary: end_boundary
        )
      end

      @file.pos = absolute_location
    end

    def size
      @file.size
    end

    def close
      @file.close
    end

    private def lock!(timeout)
      return @file.flock(File::LOCK_EX) if timeout.nil?

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout

      # LOCK_NB returns false instead of waiting, so poll until the deadline.
      until @file.flock(File::LOCK_EX | File::LOCK_NB)
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
          raise LockTimeout, "Vault is in use by another process (waited #{timeout} s)"
        end

        sleep LOCK_POLL_INTERVAL
      end
    end

    def empty?
      size == 0
    end

    private

    def verify_signature!
      raise SignatureMismatchError unless read_from(:signature, 4).unpack('C*') == [10, 68, 123, 34]
    end

    def ensure_integrity!(data)
      current_position = @file.pos

      if current_position - 1 + data.size > end_boundary
        raise OutOfBoundsWriteError.new(
          current_section: @current_section,
          current_location: current_position,
          data: data,
          section_start_boundary: start_boundary,
          section_end_boundary: end_boundary
        )
      end
    end

    def start_boundary
      SECTION_BOUNDARIES[@current_section][:start]
    end

    def end_boundary
      SECTION_BOUNDARIES[@current_section][:end] || Float::INFINITY
    end
  end
end
