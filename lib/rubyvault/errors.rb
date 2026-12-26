# frozen_string_literal: true

module RubyVault
  # Base class: `rescue RubyVault::Error` catches every vault-related error.
  class Error < StandardError
  end

  class IntegrityError < Error
  end

  # The chain head doesn't match the saved files: one was removed, reordered or replaced.
  class Tampered < IntegrityError
  end

  class TruncatedBlock < Error
  end

  class NotCommitted < Error
  end

  class UnsupportedVersion < Error
  end

  class NoPrivateKey < Error
  end

  class NoPublicKey < Error
  end

  class LockTimeout < Error
  end

  class WrongKey < Error
    def initialize(msg = "This private key does not belong to this vault (or the vault's key area is damaged).")
      super
    end
  end

  class MetadataFull < Error
    def initialize
      super("Metadata contents surpass 1472 bytes limit.")
    end
  end

  class SignatureMismatchError < Error
    def initialize
      super("Opened file's signature does not match RubyVault file signature.")
    end
  end

  class OutOfBoundsReadError < Error
    def initialize(current_section: nil, current_location: nil, requested_read_length:, section_start_boundary: nil, section_end_boundary: nil)
      @current_section = current_section
      @current_location = current_location
      @requested_read_length = requested_read_length
      @section_start_boundary = section_start_boundary
      @section_end_boundary = section_end_boundary

      if @current_section
        @msg = "Requested read is outside of section's #{current_section} boundaries. " \
               "Section boundaries: #{section_start_boundary}-#{section_end_boundary}. " \
               "Requested read for #{requested_read_length} bytes, current location is #{current_location}."
      else
        @msg = "read was called outside of lock_into block. " \
               "Requested read for #{requested_read_length} bytes."
      end

      super(@msg)
    end
  end

  class OutOfBoundsWriteError < Error
    def initialize(current_section: nil, current_location: nil, data:, section_start_boundary: nil, section_end_boundary: nil)
      @current_section = current_section
      @current_location = current_location
      @data = data
      @section_start_boundary = section_start_boundary
      @section_end_boundary = section_end_boundary
      @data_hex_string = data.bytes.map { |b| b.to_s(16).rjust(2, '0') }.join(' ')

      if @current_section
        @msg = "Illegal write outside of section's #{current_section} boundaries. " \
               "Section boundaries: #{section_start_boundary}-#{section_end_boundary}. " \
               "Tried to write #{data.size} bytes at location #{current_location}. " \
               "Data: #{@data_hex_string}"
      else
        @msg = "Write operation was called outside of lock_into block. " \
               "Tried to write #{data.size} bytes. Data: #{@data_hex_string}."
      end

      super(@msg)
    end
  end

  class OutOfBoundsMoveError < Error
    def initialize(current_section: nil, requested_move_location:, section_start_boundary: nil, section_end_boundary: nil)
      @current_section = current_section
      @requested_move_location = requested_move_location
      @section_start_boundary = section_start_boundary
      @section_end_boundary = section_end_boundary

      if @current_section
        @msg = "Requested move is outside of section's #{current_section} boundaries. " \
               "Section boundaries: #{section_start_boundary}-#{section_end_boundary}. " \
               "Requested move location: #{requested_move_location}"
      else
        @msg = "move_to was called outside of lock_into block. " \
               "Requested relative move to position #{requested_move_location}."
      end

      super(@msg)
    end
  end
end
