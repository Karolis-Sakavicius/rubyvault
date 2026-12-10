module RubyVault
  class CLI
    class Keygen < Command
      command 'keygen', 'PATH', 'Generate a 4096-bit key pair: PATH.key (private) and PATH.pub (public).'

      PRIVATE_KEY_MODE = 0o600
      PUBLIC_KEY_MODE = 0o644

      def initialize(*)
        super
        @protect = true
      end

      private

      def define_options(parser)
        parser.on('--[no-]passphrase', 'Protect the private key with a passphrase (default: yes)') { |value| @protect = value }
      end

      def call(args)
        prefix, = expect_arguments(args, 1)
        private_path = "#{prefix}.key"
        public_path = "#{prefix}.pub"
        [private_path, public_path].each { |path| raise Failure, "#{path} already exists - not overwriting it" if File.exist?(path) }

        passphrase = new_passphrase(private_path) if @protect

        stdout.puts 'Generating a 4096-bit RSA key...'
        key = OpenSSL::PKey::RSA.generate(4096)
        private_pem = passphrase ? key.private_to_pem(OpenSSL::Cipher.new('aes-256-cbc'), passphrase) : key.private_to_pem

        write_new(private_path, private_pem, PRIVATE_KEY_MODE)
        write_new(public_path, key.public_to_pem, PUBLIC_KEY_MODE)

        protection = passphrase ? 'passphrase-protected' : 'NOT passphrase-protected'
        stdout.puts "Private key: #{private_path} (#{protection}) - keep it safe, it's the only way to read the vault"
        stdout.puts "Public key:  #{public_path} - this one is enough for adding files, e.g. on a server"
      end

      def new_passphrase(path)
        passphrase = env['RUBYVAULT_PASSPHRASE'] || begin
          first = @cli.ask_secret("New passphrase for #{path}: ")
          raise Failure, 'no terminal to ask for a passphrase - set RUBYVAULT_PASSPHRASE or use --no-passphrase' if first.nil?
          raise Failure, "passphrases don't match" unless @cli.ask_secret('Repeat the passphrase: ') == first

          first
        end
        raise Failure, 'empty passphrase - use --no-passphrase for a key without one' if passphrase.empty?

        passphrase
      end

      def write_new(path, contents, mode)
        File.open(path, File::WRONLY | File::CREAT | File::EXCL, mode) { |file| file.write(contents) }
      end
    end
  end
end
