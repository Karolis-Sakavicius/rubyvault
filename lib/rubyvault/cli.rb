require 'optparse'
require 'io/console'
require 'fileutils'
require_relative '../rubyvault'

module RubyVault
  # Command-line interface: `rubyvault COMMAND [options]`.
  #
  # Each command lives in lib/rubyvault/cli/<command>.rb and registers itself. This file is not
  # loaded by `require "rubyvault"`, so apps using the library don't load it.
  class CLI
    EXIT_OK = 0
    EXIT_FAILURE = 1 # the command ran but failed: damaged files, wrong key, busy vault...
    EXIT_USAGE = 2   # bad command line

    DEFAULT_LOCK_TIMEOUT = 10 # seconds; the library default (wait forever) is unfriendly in a terminal

    # Bad command line - exits with EXIT_USAGE.
    class UsageError < StandardError; end

    # The command can't do its job - exits with EXIT_FAILURE.
    class Failure < StandardError; end

    def self.commands
      @commands ||= {}
    end

    def self.register(name, command_class)
      commands[name] = command_class
    end

    attr_reader :stdout, :stderr, :env

    # prompt: called with a message; returns the typed secret, or nil when there is no terminal.
    def initialize(argv, stdout: $stdout, stderr: $stderr, env: ENV, prompt: nil)
      @argv = argv.dup
      @stdout = stdout
      @stderr = stderr
      @env = env
      @prompt = prompt || method(:terminal_prompt)
    end

    def run
      name = @argv.shift

      case name
      when nil, 'help', '-h', '--help'
        help(@argv.first)
      when '-v', '--version'
        stdout.puts "rubyvault #{VERSION} (vault format v#{Archive::FORMAT_VERSION})"
        EXIT_OK
      else
        command_class(name).new(self, @argv).run
      end
    rescue UsageError, OptionParser::ParseError => e
      stderr.puts "rubyvault: #{e.message}"
      stderr.puts "Run 'rubyvault help' for usage."
      EXIT_USAGE
    rescue Failure, RubyVault::Error, SystemCallError => e
      stderr.puts "rubyvault: #{describe(e)}"
      EXIT_FAILURE
    rescue Interrupt
      stderr.puts
      130
    end

    def ask_secret(message)
      @prompt.call(message)
    end

    # Loads an RSA key from a PEM file, asking for the passphrase if the key is protected.
    def load_key(path)
      raise UsageError, 'no key given - use --key PATH or set RUBYVAULT_KEY' if path.nil? || path.empty?
      raise Failure, "key file not found: #{path}" unless File.file?(path)

      pem = File.read(path)
      encrypted = pem.include?('ENCRYPTED')
      key = OpenSSL::PKey.read(pem, encrypted ? passphrase_for(path) : '') # a passphrase stops OpenSSL's own prompt

      raise Failure, "#{path} is not an RSA key" unless key.is_a?(OpenSSL::PKey::RSA)
      raise Failure, "#{path} is a #{key.n.num_bits}-bit key; RubyVault needs 4096 bits" unless key.n.num_bits == 4096

      key
    rescue OpenSSL::PKey::PKeyError
      raise Failure, encrypted ? "wrong passphrase for #{path}" : "#{path} is not a valid key file"
    end

    private

    def command_class(name)
      self.class.commands[name] || raise(UsageError, "unknown command '#{name}'")
    end

    def help(command_name)
      if command_name
        stdout.puts command_class(command_name).new(self, []).help
        return EXIT_OK
      end

      width = self.class.commands.keys.map(&:size).max
      stdout.puts <<~HELP
        Usage: rubyvault COMMAND [options]

        Commands:
        #{self.class.commands.sort.map { |name, klass| "  #{name.ljust(width)}  #{klass.summary}" }.join("\n")}

        Run 'rubyvault COMMAND --help' for a command's options.

        Keys are given with --key PATH, or the RUBYVAULT_KEY environment variable.
        Passphrase-protected keys are asked for (or read from RUBYVAULT_PASSPHRASE).
        Exit status: 0 success, 1 failure (e.g. damaged files), 2 bad command line.
      HELP
      EXIT_OK
    end

    def passphrase_for(path)
      passphrase = env['RUBYVAULT_PASSPHRASE'] || ask_secret("Passphrase for #{path}: ")
      return passphrase if passphrase

      raise Failure, "#{path} is passphrase-protected, but there is no terminal to ask - set RUBYVAULT_PASSPHRASE"
    end

    def describe(error)
      case error
      when NoPrivateKey
        'this needs the private key (pass it with --key)'
      when LockTimeout
        "#{error.message} - try again later, or wait longer with --lock-timeout SECONDS"
      else
        error.message
      end
    end

    def terminal_prompt(message)
      IO.console&.getpass(message)&.chomp
    end

    # Base class for commands. A command declares itself with `command`, adds options in
    # define_options and does its work in call(args), returning an exit status.
    class Command
      class << self
        attr_reader :command_name, :arguments, :summary

        def command(name, arguments, summary)
          @command_name = name
          @arguments = arguments
          @summary = summary
          CLI.register(name, self)
        end
      end

      def initialize(cli, argv)
        @cli = cli
        @argv = argv
        @lock_timeout = DEFAULT_LOCK_TIMEOUT
      end

      def run
        parser = option_parser
        args = parser.parse(@argv)
        return (stdout.puts(parser.help) || EXIT_OK) if @help

        status = call(args)
        status.is_a?(Integer) ? status : EXIT_OK # commands only return a status when it isn't success
      end

      def help
        option_parser.help
      end

      private

      def define_options(_parser); end

      def option_parser
        OptionParser.new do |parser|
          parser.banner = "Usage: rubyvault #{self.class.command_name} #{self.class.arguments}\n\n#{self.class.summary}\n\nOptions:"
          define_options(parser)
          parser.on('-h', '--help', 'Show this help') { @help = true }
        end
      end

      # --key and --lock-timeout, for commands that open a vault.
      def vault_options(parser)
        parser.on('-k', '--key PATH', 'RSA key file (default: $RUBYVAULT_KEY)') { |path| @key_path = path }
        parser.on('--lock-timeout SECONDS', Float,
                  "Give up if the vault stays busy this long (default: #{DEFAULT_LOCK_TIMEOUT})") do |seconds|
          raise UsageError, '--lock-timeout must be 0 or more' if seconds.negative?

          @lock_timeout = seconds
        end
      end

      def stdout = @cli.stdout
      def stderr = @cli.stderr
      def env = @cli.env

      def key
        @key ||= @cli.load_key(@key_path || env['RUBYVAULT_KEY'])
      end

      def require_private_key!
        raise NoPrivateKey unless key.private?
      end

      def expect_arguments(args, count)
        return args if count === args.size # rubocop:disable Style/CaseEquality

        raise UsageError, "wrong number of arguments - usage: rubyvault #{self.class.command_name} #{self.class.arguments}"
      end

      def existing_vault!(path)
        raise Failure, "no such vault: #{path}" unless File.file?(path)
        raise Failure, "#{path} is empty - not a vault" if File.empty?(path)

        path
      end

      def open_vault(path, &block)
        Archive.open(existing_vault!(path), rsa_pem: key, lock_timeout: @lock_timeout, &block)
      end

      # Names come from whoever added the file - never print control characters (terminal escapes).
      def printable(text)
        text.to_s.gsub(/[[:cntrl:]]/, '?')
      end

      def human_size(bytes)
        units = %w[B KB MB GB TB]
        size = bytes.to_f
        unit = 0

        while size >= 1024 && unit < units.size - 1
          size /= 1024
          unit += 1
        end

        unit.zero? ? "#{bytes} B" : format('%.1f %s', size, units[unit])
      end

      def human_time(unix_seconds)
        Time.at(unix_seconds).strftime('%Y-%m-%d %H:%M')
      end

      def pluralize(count, word)
        "#{count} #{word}#{'s' unless count == 1}"
      end

      # Prints rows as aligned columns. right: indexes of right-aligned columns.
      def print_table(rows, right: [])
        widths = rows.transpose.map { |column| column.map { |cell| cell.to_s.size }.max }

        rows.each do |row|
          cells = row.each_with_index.map do |cell, i|
            right.include?(i) ? cell.to_s.rjust(widths[i]) : cell.to_s.ljust(widths[i])
          end
          stdout.puts cells.join('  ').rstrip
        end
      end

      # "#3 photo.jpg" - numbers match `rubyvault list`.
      def label(vault, file)
        "##{vault.files.index(file) + 1} #{printable(file.name)}"
      end
    end
  end
end

Dir[File.join(__dir__, 'cli', '*.rb')].sort.each { |command| require command }
