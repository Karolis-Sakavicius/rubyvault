class MetadataFull < StandardError
  def initialize
    super("Metadata contents surpass 1496 bytes limit.")
  end
end
