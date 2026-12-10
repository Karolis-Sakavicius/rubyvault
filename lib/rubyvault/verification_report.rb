module RubyVault
  # Result of Archive#verify.
  #
  # files_checked:     number of saved files that were checked
  # damaged:           [[file_block, error], ...] for every file that failed
  # uncommitted_bytes: leftovers from an interrupted save (ignored when reading, removed by the
  #                    next save) - informational, not damage
  VerificationReport = Struct.new(:files_checked, :damaged, :uncommitted_bytes, keyword_init: true) do
    def ok?
      damaged.empty?
    end

    def summary
      return "All #{pluralize(files_checked, 'file')} intact" if ok?

      offsets = damaged.map { |file, _error| file.offset }.join(', ')
      "#{damaged.size} of #{pluralize(files_checked, 'file')} damaged (offsets #{offsets})"
    end

    private

    def pluralize(count, word)
      "#{count} #{word}#{'s' unless count == 1}"
    end
  end
end
