require 'openssl'

module RubyVault
  # The chain head: 16 bytes in the header (2024-2039) that every save re-wraps once per new block:
  #
  #   H(0) = ORIGIN
  #   H(n) = AES-256(chain key of block n, H(n-1))
  #
  # Only the newest value is stored. Wrapping needs nothing but the current head and the new
  # block's own K, so writers with just the public key can do it. Unwrapping needs every block's
  # K, so only the private key can walk the chain back to H(0). Someone without it can't rebuild
  # the head of the vault with a block removed, reordered or replaced, and the owner notices.
  #
  # AES-256-ECB is used on exactly one 16-byte block, which makes it the raw AES permutation.
  module Chain
    SIZE = 16
    ORIGIN = ("\0" * SIZE).b.freeze # H(0) of an unsealed vault

    class << self
      def wrap(chain_key, head)
        aes(:encrypt, chain_key, head)
      end

      def unwrap(chain_key, head)
        aes(:decrypt, chain_key, head)
      end

      private

      def aes(direction, chain_key, head)
        raise ArgumentError, "chain head must be #{SIZE} bytes" unless head.bytesize == SIZE

        cipher = OpenSSL::Cipher.new('aes-256-ecb').public_send(direction)
        cipher.key = chain_key
        cipher.padding = 0
        cipher.update(head) + cipher.final
      end
    end
  end
end
