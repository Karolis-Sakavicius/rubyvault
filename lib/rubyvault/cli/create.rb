module RubyVault
  class CLI
    class Create < Command
      command 'create', 'VAULT', 'Create a new, empty vault. Needs the private key.'

      def initialize(*)
        super
        @metadata = []
      end

      private

      def define_options(parser)
        vault_options(parser)
        parser.on('--meta KEY=VALUE', 'Add a plaintext metadata row (repeatable)') { |pair| @metadata << [*split_pair(pair), false] }
        parser.on('--secret-meta KEY=VALUE', 'Add an encrypted metadata row (repeatable)') do |pair|
          @metadata << [*split_pair(pair), true]
        end
      end

      def call(args)
        path, = expect_arguments(args, 1)
        raise Failure, "#{path} already exists" if File.exist?(path)

        require_private_key!

        begin
          Archive.open(path, rsa_pem: key, lock_timeout: @lock_timeout) do |vault|
            @metadata.each do |meta_key, value, encrypt|
              vault.metadata.add_metadata(key: meta_key, value: value, encrypt: encrypt)
            rescue ArgumentError => e
              raise Failure, "metadata '#{meta_key}': #{e.message}"
            end

            vault.save!
          end
        rescue StandardError
          File.delete(path) if File.exist?(path) # didn't exist before - don't leave a half-made vault
          raise
        end

        stdout.puts "Created #{path}"
      end

      def split_pair(pair)
        meta_key, value = pair.split('=', 2)
        raise UsageError, "metadata must look like KEY=VALUE, got '#{pair}'" if value.nil? || meta_key.empty?

        [meta_key, value]
      end
    end
  end
end
