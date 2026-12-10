module RubyVault
  class CLI
    class Add < Command
      command 'add', 'VAULT FILE...', 'Add files to the vault. The public key is enough.'

      private

      def define_options(parser)
        vault_options(parser)
        parser.on('--name NAME', 'Store the file under this name (only with a single file)') { |name| @name = name }
      end

      def call(args)
        vault_path, *paths = expect_arguments(args, 2..)
        raise UsageError, '--name can only be used with a single file' if @name && paths.size > 1

        open_vault(vault_path) do |vault|
          # Queue everything first: one bad file means nothing is added.
          paths.each do |path|
            vault.add_file(path, name: @name)
          rescue ArgumentError => e
            raise Failure, "can't add #{path}: #{e.message}"
          end

          vault.save!

          paths.each do |path|
            stored_as = " as #{printable(@name)}" if @name
            stdout.puts "Added #{printable(path)}#{stored_as} (#{human_size(File.size(path))})"
          end
          stdout.puts "#{pluralize(paths.size, 'file')} added to #{vault_path}"
        end
      end
    end
  end
end
