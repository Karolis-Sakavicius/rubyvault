module RubyVault
  class CLI
    class Info < Command
      command 'info', 'VAULT', 'Show a summary of the vault. The public key is enough.'

      private

      def define_options(parser)
        vault_options(parser)
      end

      def call(args)
        path, = expect_arguments(args, 1)

        open_vault(path) do |vault|
          files = vault.files
          metadata = vault.metadata.to_a

          print_table([
            ['Vault:', "#{path} (#{human_size(File.size(path))})"],
            ['Format:', "v#{vault.version}"],
            ['Sealed:', vault.sealed? ? "yes (checked by 'rubyvault verify')" : 'no'],
            ['Files:', "#{files.size} (#{human_size(files.sum(&:content_length))} of contents)"],
            ['Damaged:', damaged_text(files)],
            ['Metadata:', "#{pluralize(metadata.size, 'row')}, #{metadata.count { |row| row[:encrypted] }} encrypted"],
            ['Uncommitted:', uncommitted_text(vault.uncommitted_bytes)]
          ])

          metadata.each do |row|
            stdout.puts "  #{printable(row[:key])} = #{printable(row[:value])}#{'  (encrypted)' if row[:encrypted]}"
          end
        end
      end

      def damaged_text(files)
        return 'unknown - needs the private key' unless key.private?

        "#{files.count(&:damaged?)} (contents are only checked by 'rubyvault verify')"
      end

      def uncommitted_text(bytes)
        return '0 B' if bytes.zero?

        "#{human_size(bytes)} (left over from an interrupted save; removed by the next save)"
      end
    end
  end
end
