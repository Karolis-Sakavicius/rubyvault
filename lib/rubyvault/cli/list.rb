module RubyVault
  class CLI
    class List < Command
      command 'list', 'VAULT', "List the files, numbered for 'rubyvault extract'. The public key is enough."

      private

      def define_options(parser)
        vault_options(parser)
      end

      def call(args)
        path, = expect_arguments(args, 1)

        open_vault(path) do |vault|
          return stdout.puts('No files.') if vault.files.empty?

          rows = vault.files.each_with_index.map do |file, i|
            [
              (i + 1).to_s,
              printable(file.name),
              human_size(file.content_length),
              human_time(file.mtime),
              file.damaged? ? "damaged: #{file.damage.message}" : ''
            ]
          end
          print_table([['#', 'Name', 'Size', 'Modified', '']] + rows, right: [0, 2])

          stdout.puts "\nNames are encrypted - use the private key to see them." unless key.private?
        end
      end
    end
  end
end
