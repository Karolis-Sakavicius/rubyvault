module RubyVault
  # Result of Archive#verify.
  #
  # files_checked:     number of saved files that were checked
  # damaged:           [[file_block, error], ...] for every file that failed
  # uncommitted_bytes: leftovers from an interrupted save (ignored when reading, removed by the
  #                    next save) - informational, not damage
  # chain:             :intact, :tampered or :unverifiable (see CommitRecord#check)
  # chain_break:       for :unverifiable, the file whose padlocked key can't be read
  # sealed:            whether the chain was checked against the owner's seal. An intact but
  #                    unsealed chain proves no file was removed, but not who made the vault.
  VerificationReport = Struct.new(:files_checked, :damaged, :uncommitted_bytes, :chain, :chain_break, :sealed,
                                  keyword_init: true) do
    def ok?
      damaged.empty? && chain == :intact
    end

    def tampered?
      chain == :tampered
    end

    def summary
      [files_summary, chain_summary].compact.join('; ')
    end

    private

    def files_summary
      return "All #{pluralize(files_checked, 'file')} intact" if damaged.empty?

      offsets = damaged.map { |file, _error| file.offset }.join(', ')
      "#{damaged.size} of #{pluralize(files_checked, 'file')} damaged (offsets #{offsets})"
    end

    def chain_summary
      case chain
      when :intact then 'not sealed' unless sealed
      when :tampered then 'chain broken: files were removed, reordered or replaced'
      when :unverifiable then "chain can't be checked past the file at offset #{chain_break.offset}"
      end
    end

    def pluralize(count, word)
      "#{count} #{word}#{'s' unless count == 1}"
    end
  end
end
