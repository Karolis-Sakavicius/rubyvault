module RubyVault
  # Result of Archive#extract_all.
  #
  # written: [[file_block, path], ...] for every file that was extracted
  # failed:  [[file_block, error], ...] for every file that was skipped because it's damaged
  ExtractionReport = Struct.new(:written, :failed, keyword_init: true) do
    def ok?
      failed.empty?
    end

    def summary
      text = "Extracted #{pluralize(written.size, 'file')}"
      return text if ok?

      offsets = failed.map { |file, _error| file.offset }.join(', ')
      "#{text}, #{failed.size} damaged and skipped (offsets #{offsets})"
    end

    private

    def pluralize(count, word)
      "#{count} #{word}#{'s' unless count == 1}"
    end
  end
end
