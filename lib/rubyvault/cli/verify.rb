module RubyVault
  class CLI
    class Verify < Command
      command 'verify', 'VAULT', "Check every file, and that none was removed or reordered. Needs the private key."

      private

      def define_options(parser)
        vault_options(parser)
        parser.on('-v', '--verbose', 'List every file, not only damaged ones') { @verbose = true }
      end

      def call(args)
        path, = expect_arguments(args, 1)

        open_vault(path) do |vault|
          require_private_key!
          total = vault.files.count { |file| !file.changes_pending? }

          report = vault.verify do |file, error|
            show_progress(vault.files.index(file) + 1, total)

            if error
              print_line "  DAMAGED  #{label(vault, file)}: #{error.message}"
            elsif @verbose
              print_line "  ok       #{label(vault, file)}"
            end
          end
          clear_progress

          stdout.puts summary(vault, report)
          stdout.puts chain_summary(vault, report)
          if report.uncommitted_bytes.positive?
            stdout.puts "Note: #{human_size(report.uncommitted_bytes)} left over from an interrupted save " \
                        '(not part of the vault; removed by the next save).'
          end

          report.ok? ? EXIT_OK : EXIT_FAILURE
        end
      end

      def summary(vault, report)
        return "All #{pluralize(report.files_checked, 'file')} intact" if report.damaged.empty?

        numbers = report.damaged.map { |file, _| "##{vault.files.index(file) + 1}" }.join(', ')
        "#{report.damaged.size} of #{pluralize(report.files_checked, 'file')} damaged (#{numbers})"
      end

      def chain_summary(vault, report)
        case report.chain
        when :intact
          if report.sealed
            'Sealed and intact: no saved file was removed, reordered or replaced.'
          else
            "Chain intact, but the vault isn't sealed: no saved file was removed, but it can't be confirmed " \
              'that you created it. RubyVault seals every vault it creates.'
          end
        when :tampered
          'TAMPERED: the chain is broken. Files were removed, reordered or replaced after they were saved.'
        when :unverifiable
          "Chain can't be checked: the key of ##{vault.files.index(report.chain_break) + 1} is unreadable, " \
            "so it can't be confirmed that no file was removed."
        end
      end

      # Verifying a big vault takes a while: show a counter on the terminal (never in pipes or logs).
      def show_progress(done, total)
        return unless stderr.tty?

        stderr.print "\rChecking #{done}/#{total}..."
        @progress_shown = true
      end

      def clear_progress
        stderr.print "\r\e[K" if @progress_shown
        @progress_shown = false
      end

      def print_line(text)
        clear_progress
        stdout.puts text
      end
    end
  end
end
