module RubyVault
  class CLI
    class Extract < Command
      command 'extract', 'VAULT DIR [NUMBER...]',
              "Extract all files, or the numbers shown by 'rubyvault list', into DIR. Needs the private key."

      private

      def define_options(parser)
        vault_options(parser)
      end

      def call(args)
        vault_path, dir, *numbers = expect_arguments(args, 2..)
        numbers = parse_numbers(numbers)

        open_vault(vault_path) do |vault|
          require_private_key!
          selected = select_files(vault, numbers)
          FileUtils.mkdir_p(dir)

          report = vault.extract_all(dir, files: selected) do |file, result|
            if result.is_a?(Exception)
              stdout.puts "  DAMAGED  #{label(vault, file)}: #{result.message}"
            else
              stdout.puts "  ok       #{label(vault, file)} -> #{printable(result)}"
            end
          end

          stdout.puts summary(vault, report)
          report.ok? ? EXIT_OK : EXIT_FAILURE
        end
      end

      def parse_numbers(numbers)
        numbers.map do |number|
          raise UsageError, "'#{number}' is not a file number - see 'rubyvault list'" unless number.match?(/\A[1-9]\d*\z/)

          number.to_i
        end.uniq
      end

      def select_files(vault, numbers)
        return nil if numbers.empty? # everything

        numbers.map do |number|
          vault.files[number - 1] || raise(UsageError, "no file ##{number} - the vault has #{pluralize(vault.files.size, 'file')}")
        end
      end

      def summary(vault, report)
        text = "Extracted #{pluralize(report.written.size, 'file')}"
        return text if report.ok?

        "#{text}, #{report.failed.size} damaged and skipped (#{report.failed.map { |file, _| "##{vault.files.index(file) + 1}" }.join(', ')})"
      end
    end
  end
end
