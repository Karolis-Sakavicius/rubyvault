# frozen_string_literal: true

require_relative 'lib/rubyvault/version'

Gem::Specification.new do |spec|
  spec.name = "rubyvault"
  spec.version = RubyVault::VERSION
  spec.authors = ["Karolis Sakavicius"]
  spec.email = ["mail@karolio.lt"]

  spec.summary = "Append-only encrypted file vault: anyone with the public key can add files, only the private key can read them."
  spec.description = <<~DESC
    RubyVault stores files in a single encrypted vault file. Files are added with only the
    RSA public key (RSA-OAEP + AES-256-GCM per file), and can be listed and extracted
    with the private key. Vault metadata is authenticated with HMAC-SHA256.
  DESC
  spec.license = "MIT"
  spec.homepage = "https://github.com/Karolis-Sakavicius/rubyvault"
  spec.required_ruby_version = ">= 3.0"

  # Only library code and docs are packaged - never keys or vault files.
  spec.files = Dir["lib/**/*.rb", "exe/*", "README.md", "LICENSE"]
  spec.bindir = "exe"
  spec.executables = ["rubyvault"]
  spec.require_paths = ["lib"]
end
