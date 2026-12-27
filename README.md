# RubyVault

An append-only encrypted vault: a single file that **anyone holding the public key can add files to**, but **only the private key can read**.

Typical use: keep only the public key on a server. The server can keep adding uploads to the vault, but if the server is ever compromised, the attacker can't read anything that's already in it.

It's a hobby project. The file format (v4) may still change in incompatible ways until 1.0.

## Features

* Each file is encrypted with its own random key (AES-256-GCM), which is "padlocked" with the vault's RSA-4096 public key (RSA-OAEP-SHA256).
* File names are encrypted too, and padded so their length doesn't show.
* Vault metadata (rows such as a title) can be encrypted or plaintext. All metadata is authenticated with HMAC-SHA256.
* Any change to a file's name, size, mtime or contents is detected.
* **Removed, reordered or swapped files are detected** by `verify`, even though writers only have the public key. So is replacing the whole vault with another one: every vault's chain starts at a **seal** only the owner's private key can compute (see [the seal](#the-seal)).
* **The wrong key is refused.** The vault stores a fingerprint of its public key, so a key of another vault can't open it, and can't add files the owner could never read.
* No limit on the number of files. Files are streamed in 1 MB chunks, so large files don't need to fit in memory.
* **Crash-safe appends:** a save interrupted at any point (crash, `kill -9`, power cut) never leaves a vault that can't be opened.
* **Safe for concurrent use:** processes and threads adding to the same vault wait for each other, with an optional timeout.
* **One damaged block doesn't take down the vault.** It's reported, and the rest stays readable.
* **A `rubyvault` command-line tool** for creating vaults, adding, listing, extracting and verifying files, and generating keys.

## Requirements

* Ruby 3.0 or newer, with OpenSSL.
* An RSA key pair of exactly **4096 bits**.
* The vault file on a **local** filesystem. File locking (`flock`) is unreliable on network filesystems such as NFS.

## Installation

RubyVault isn't published to RubyGems. Add it to your Gemfile from Git:

```ruby
gem "rubyvault", git: "https://github.com/Karolis-Sakavicius/rubyvault.git"
```

or from a local checkout while developing:

```ruby
gem "rubyvault", path: "../rubyvault"
```

## Generating keys

The easiest way is the command-line tool. It asks for a passphrase to protect the private key:

```sh
rubyvault keygen vault        # writes vault.key (private, rw-------) and vault.pub (public)
```

With `openssl`:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out vault.key   # private key - keep it safe
openssl pkey -in vault.key -pubout -out vault.pub                              # public key - goes to the server
```

Or in Ruby:

```ruby
key = OpenSSL::PKey::RSA.generate(4096)
File.write("vault.key", key.private_to_pem)
File.write("vault.pub", key.public_to_pem)
```

If you lose the private key, nothing in the vault can be recovered. Never commit keys: `*.key`, `*.pem` and `*.rvault` are already ignored in this repository.

## Usage

```ruby
require "rubyvault"

private_key = OpenSSL::PKey::RSA.new(File.read("vault.key"))
public_key  = OpenSSL::PKey::RSA.new(File.read("vault.pub"))
```

### Creating a vault

Creating a vault requires the **private key**.

```ruby
RubyVault::Archive.open("photos.rvault", rsa_pem: private_key) do |vault|
  vault.metadata.add_metadata(key: "title", value: "Holiday photos", encrypt: true)
  vault.save!
end
```

### Adding files (public key is enough)

```ruby
RubyVault::Archive.open("photos.rvault", rsa_pem: public_key) do |vault|
  vault.add_file("/tmp/IMG_0001.jpg")                        # name and mtime are taken from the file
  vault.add_file("/tmp/upload-x7f3", name: "Nida beach.jpg") # store under a different name
  vault.add_file("/tmp/upload-x7f4", name: "Dunes.jpg", mtime: Time.new(2026, 7, 14))
  vault.save!
end
```

`add_file` only queues the file. Nothing is written until `save!`. Invalid input is rejected immediately by `add_file` with an `ArgumentError`:

* the path isn't a regular file
* the name is empty, isn't valid UTF-8, or contains a NUL byte
* the name is longer than 256 **bytes** (about 128 Lithuanian or 85 CJK characters)

`save!` raises `IOError` if a queued file changed size before it was saved.

### Listing and extracting (private key)

```ruby
RubyVault::Archive.open("photos.rvault", rsa_pem: private_key) do |vault|
  vault.metadata.to_a      # => [{key: "title", value: "Holiday photos", encrypted: true}]

  vault.files.each do |file|
    puts "#{file.name}  #{file.content_length} bytes  #{Time.at(file.mtime)}"
  end

  vault.files.first.extract_to("restored/")   # => "restored/IMG_0001.jpg"
  vault.files.first.extract(io)               # or stream into any IO (File, StringIO, socket...)
end
```

`extract_to(dir)` is the safe way to write files to disk:

* **Contents are written to a temporary file first,** and moved into place only after they've been verified. A damaged file never leaves a partial copy behind.
* **Existing files are never overwritten.** `photo.jpg` becomes `photo (1).jpg`, `photo (2).jpg`, ...
* **Only the last part of the stored name is used.** Names are untrusted (anyone with the public key chooses them), so `../../x` is written as `x`, inside `dir`.
* **Names are shortened to fit the filesystem's 255-byte limit,** keeping the extension.
* **The stored mtime is restored.**
* **Extracted files are readable only by you** (permissions `rw-------`), whatever your umask is. Use `File.chmod` afterwards if you want them shared.

`extract(io)` checks the contents only **at the end**, because the data is streamed. If it raises `IntegrityError`, discard whatever was already written to `io`.

With only the public key, names and encrypted metadata show as `"[ENCRYPTED]"`, and extracting raises `NoPrivateKey`.

### Extracting everything

`extract_all(dir)` runs `extract_to` for every saved file. A damaged file is **skipped** and the rest are still extracted. Filesystem errors (disk full, no permission) stop it, because they would fail for every file anyway.

```ruby
RubyVault::Archive.open("photos.rvault", rsa_pem: private_key) do |vault|
  report = vault.extract_all("restored/") { |file, path_or_error| puts "#{file.name} -> #{path_or_error}" } # block is optional

  report.ok?      # => false
  report.summary  # => "Extracted 213 files, 1 damaged and skipped (offsets 7688)"
  report.written  # => [[file, "restored/IMG_0001.jpg"], ...]
  report.failed   # => [[file, #<RubyVault::IntegrityError: Contents at offset 7688 failed authentication>]]
end
```

A block whose name is damaged but whose contents are intact counts as written, as `damaged-block-<offset>`.

### Damaged blocks

If a file's key or name can't be decrypted, the block is marked as damaged instead of stopping the vault from opening. This can happen because the block was corrupted, or because it was added with a **different public key**.

```ruby
vault.files.reject(&:damaged?)   # healthy files only
file.damaged?                    # => true
file.name                        # => "[DAMAGED]"
file.damage                      # => #<RubyVault::IntegrityError: File name at offset 0 failed authentication>
file.extract_to("restored/")     # may still work: contents are verified separately ("damaged-block-<offset>")
```

Damage is only detectable with the private key. Damaged *contents* are only noticed when the file is extracted or verified.

### Verifying

`verify` checks the key, name and **contents** of every saved file, and that no saved file was removed, reordered or replaced. It writes nothing. It needs the private key, and it reads and decrypts the whole vault, so it takes a while on big vaults. A damaged file doesn't stop the check.

```ruby
RubyVault::Archive.open("photos.rvault", rsa_pem: private_key) do |vault|
  report = vault.verify { |file, error| puts "#{error ? 'DAMAGED' : 'ok'}  #{file.name}" } # block is optional

  report.ok?                # => false
  report.summary            # => "1 of 214 files damaged (offsets 7688)"
  report.damaged            # => [[file, #<RubyVault::IntegrityError: Contents at offset 7688 failed authentication>]]
  report.chain              # => :intact, :tampered or :unverifiable
  report.uncommitted_bytes  # => 0 - leftovers from an interrupted save, not damage

  vault.verify!             # same, but raises Tampered if the chain is broken,
                            # or IntegrityError if anything is damaged
  vault.files.first.verify! # a single file
end
```

The chain result is one of:

* `:intact`: every saved file is still there, in its original order, and the vault was created with your private key.
* `:tampered`: a saved file was removed, moved or replaced, the chain head was changed, or the vault wasn't created with your private key. `ok?` is false and `tampered?` is true.
* `:unverifiable`: some file's padlocked key can't be read, so the check can't get past it (`report.chain_break` is that file). The other files are still readable, but it can't be confirmed that nothing was removed. An accident and an attack look the same here.

Damaged *contents* don't affect the chain: the key is still readable, so the check still works.

The metadata needs no separate check: it's verified every time the vault is opened with the private key.

### Concurrent access and timeouts

An open `Archive` holds an exclusive lock on the vault until it's closed. Other `Archive`s (in other processes or threads) wait for it, so concurrent uploads can never overwrite each other.

* **Keep vaults open briefly.** Prefer the block form of `Archive.open`, which always closes the vault.
* **Never open the same vault twice in the same thread.** The inner `open` would wait forever for the lock held by the outer one.
* **Use `lock_timeout:`** (seconds) to give up instead of waiting forever:

```ruby
RubyVault::Archive.open("photos.rvault", rsa_pem: public_key, lock_timeout: 5) do |vault|
  # ...
end
# raises RubyVault::LockTimeout if another Archive keeps the vault open for more than 5 s
```

| `lock_timeout:` | Behaviour |
|---|---|
| `nil` (default) | wait as long as it takes |
| a number | wait up to that many seconds, then raise `LockTimeout` |
| `0` | try once and give up immediately |

### Using it in Rails

Keep only the **public key** on the server. Rack deletes upload temp files when the request ends, so copy the upload somewhere the job can reach before handing it over:

```ruby
# app/controllers/uploads_controller.rb
def create
  upload = params.require(:file)
  staged = Rails.root.join("tmp/vault-staging", SecureRandom.uuid).to_s
  FileUtils.mkdir_p(File.dirname(staged))
  FileUtils.cp(upload.path, staged)

  AddToVaultJob.perform_later(staged, upload.original_filename.unicode_normalize.byteslice(0, 256).scrub(""))
  head :accepted
end

# app/jobs/add_to_vault_job.rb
class AddToVaultJob < ApplicationJob
  retry_on RubyVault::LockTimeout, wait: 10.seconds

  PUBLIC_KEY = OpenSSL::PKey::RSA.new(File.read(Rails.root.join("config/vault.pub")))

  def perform(path, name)
    RubyVault::Archive.open(Rails.root.join("storage/photos.rvault").to_s, rsa_pem: PUBLIC_KEY, lock_timeout: 60) do |vault|
      vault.add_file(path, name: name)
      vault.save!
    end
    File.delete(path)
  end
end
```

For web requests that only open the vault briefly (for example to count files), use a short `lock_timeout` and show a "busy, try again" message on `LockTimeout`.

## Command line

The gem installs a `rubyvault` command. In this repository, run it as `ruby exe/rubyvault` (or `bundle exec exe/rubyvault`).

```sh
rubyvault keygen vault                                     # vault.key + vault.pub
rubyvault create photos.rvault --key vault.key --meta title=Photos --secret-meta owner=me
rubyvault add photos.rvault IMG_*.jpg --key vault.pub      # the public key is enough
rubyvault add photos.rvault /tmp/x7f3 --name "Nida beach.jpg" --key vault.pub
rubyvault info photos.rvault --key vault.pub               # summary; works with either key
rubyvault list photos.rvault --key vault.key               # numbered list (names need the private key)
rubyvault extract photos.rvault restored/ --key vault.key          # everything
rubyvault extract photos.rvault restored/ 1 5 7 --key vault.key    # numbers from `list`
rubyvault verify photos.rvault --key vault.key [--verbose]
```

```
$ rubyvault list photos.rvault --key vault.key
#  Name              Size  Modified
1  IMG_0001.jpg    3.2 MB  2026-07-14 12:31
2  Nida beach.jpg  2.9 MB  2026-07-14 18:02
3  [DAMAGED]       1.1 MB  2026-07-15 09:10  damaged: File key at offset 7688 cannot be decrypted with this private key

$ rubyvault verify photos.rvault --key vault.key
  DAMAGED  #3 [DAMAGED]: File key at offset 7688 cannot be decrypted with this private key
1 of 3 files damaged (#3)
Chain can't be checked: the key of #3 is unreadable, so it can't be confirmed that no file was removed.

$ rubyvault verify photos.rvault --key vault.key
All 3 files intact
Sealed and intact: no saved file was removed, reordered or replaced.
```

* **Keys:** `--key PATH`, or set `RUBYVAULT_KEY`. Passphrase-protected private keys are asked for on the terminal. For scripts, set `RUBYVAULT_PASSPHRASE` (keep in mind that other programs running as you can read environment variables).
* **Busy vaults:** commands give up after **10 seconds** if another program has the vault open. Change that with `--lock-timeout SECONDS` (`0` = don't wait).
* **Damaged files:** `extract` skips them and extracts the rest; `verify` lists them. Both then exit with status 1. `verify` also exits with 1 if the chain is broken or can't be checked.
* **Safe by default:** `create` and `keygen` never overwrite existing files. `extract` creates the directory if needed and never overwrites files in it. File names are untrusted, so control characters in them are shown as `?`.
* **Exit status:** `0` success, `1` failure (damaged files, wrong key or passphrase, busy vault...), `2` bad command line.

Run `rubyvault help` or `rubyvault COMMAND --help` for all options.

## Errors

Every vault-specific error inherits from `RubyVault::Error`, so `rescue RubyVault::Error` catches all of them.

| Error | When |
|---|---|
| `NoPrivateKey` | Creating a vault, adding metadata or extracting with only the public key |
| `WrongKey` | The key (public or private) doesn't belong to this vault, or the vault's key area is damaged |
| `IntegrityError` | Metadata, a name or contents failed authentication; a block has no valid signature |
| `Tampered` | `verify!` found that saved files were removed, reordered or replaced (a subclass of `IntegrityError`) |
| `TruncatedBlock` | Committed data is missing from the end of the vault |
| `SignatureMismatchError` | The file isn't a RubyVault vault |
| `UnsupportedVersion` | The vault uses a different format version |
| `MetadataFull` | Metadata rows would exceed 1,440 bytes |
| `NotCommitted` | Extracting a file that was added but not saved yet |
| `LockTimeout` | `lock_timeout` ran out while another `Archive` had the vault open |

Invalid arguments (bad names, non-files, a key that isn't 4096 bits, a bad `lock_timeout`) raise `ArgumentError`.

## Security model

**What it protects against:** someone who gets the vault file, or the server with the public key, **can't read** file contents, file names or encrypted metadata, and **can't change** existing ones without it being detected. They also **can't remove, reorder or replace** saved files, or swap in a whole different vault, without `verify` noticing.

**What it doesn't hide:** anyone with the vault file can see:

* how many files it contains, and their exact sizes and modification times
* plaintext metadata rows, and the total size of the metadata

**What it doesn't prevent:**

* **Going back to an older copy.** An older copy of the vault is a perfectly valid vault. Anyone who has one can hand it back instead of the current one: the writer of the newest file (who had the vault just before adding it), backups, sync services' version history. Nothing inside a single file can tell "older" from "newer with files removed".
* **Removing files, loudly.** Deleting the vault, or damaging a file's padlocked key, is always possible. `verify` then reports the chain as unverifiable instead of intact.
* **Adding junk.** Anyone with the public key can add files, including garbage. RubyVault refuses to open a vault with a *different* key (see the key fingerprint), but a block padlocked with another key could still be written by other software. It shows up as damaged, and the chain can't be checked past it.
* **Damage from crashes during metadata edits.** Metadata edits (private key only) overwrite the header in place. A crash in the middle of one can leave a vault whose metadata fails authentication. Adding files is crash-safe; editing metadata isn't yet.

## File format (v4)

All integers are little-endian. The vault is a 2,048-byte header followed by file blocks.

### Header

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | signature | `0A 44 7B 22` |
| 4 | 1 | format version | `4` |
| 5 | 1 | flags | reserved, `0`. Written only when the vault is created |
| 6 | 512 | padlocked metadata key M | RSA-OAEP-SHA256 |
| 518 | 32 | key fingerprint | SHA-256 of the public key (DER SubjectPublicKeyInfo) |
| 550 | 2 | metadata length T | `S<` |
| 552 | T | metadata rows | see below |
| 552+T | 32 | metadata tag | HMAC-SHA256 over bytes 0 … 551+T |
| 2024 | 16 | chain head H | see below |
| 2040 | 8 | committed length | `Q<`, bytes of file blocks that belong to the vault |
| 2048 | | file blocks | |

**The key fingerprint** is checked every time the vault is opened, with either key: a key of another vault raises `WrongKey` before anything is read or written. Without it, a server configured with the wrong public key would keep adding files that you could never open. It's the same value as `openssl pkey -pubin -in vault.pub -outform DER | sha256sum`, and `rubyvault info` shows it.

Metadata rows and their tag must fit before byte 2024, so the rows can take at most **1,440 bytes**. Each row is:

| Size | Field |
|---|---|
| 1 | flags: bit 7 (`0x80`) = encrypted, bits 0–6 reserved |
| 1 | key length k (≤ 255) |
| 1 | value length v (≤ 255) |
| k | key |
| v | value |

Encrypted keys and values use AES-256-CTR with a zero IV, as one continuous keystream across all encrypted rows in order. New rows continue the stream, and existing rows are never rewritten. The keys come from M:

* `enc_key = HKDF-SHA256(M, info: "rubyvault v4 meta enc")`
* `mac_key = HKDF-SHA256(M, info: "rubyvault v4 meta mac")`

**The commit record** (bytes 2024–2047: the chain head and the committed length) is deliberately outside the metadata tag, so saves with only the public key can update it. A save writes the block, `fsync`s, and only then writes the new commit record in one 24-byte write (and `fsync`s again). Bytes after the committed length are leftovers from an interrupted save: they're ignored when reading, and removed by the next save.

### The chain head

Every save wraps the chain head once per new block, using a key derived from that block's own K:

```
H(0) = the owner's seal, see below
H(n) = AES-256(chain_key of block n, H(n-1))    # one block, raw AES (ECB, no padding)
chain_key = HKDF-SHA256(K, info: "rubyvault v4 chain")
```

Only the newest H is stored. Wrapping needs only the current head and the new block's K, so writers with only the public key can do it. Checking needs every block's K, so it needs the private key: `verify` unwraps H with each block's chain key, newest block first, and expects to end up at H(0).

Removing the newest block would mean storing the previous head, `AES⁻¹(chain_key, H)`, and the newest block's K is padlocked. Removing, moving or swapping a block anywhere else would need the keys of every block after it. Either way, the unwrapping no longer ends at H(0).

### The seal

Every vault starts its chain at a value only the owner can compute:

```
vault_id = SHA-256(header bytes 6–517)             # the padlocked metadata key: random, unique per vault
seal_key = HKDF-SHA256(d, info: "rubyvault v4 seal")  # d: the RSA private exponent, big-endian bytes
H(0)     = HMAC-SHA256(seal_key, vault_id)[0, 16]
```

So nothing extra is stored, and the seal is the same however the private key file is stored. Someone without the private key who builds a new chain, on a new vault or on this vault's header, can only guess H(0), and `verify` reports the chain as tampered. An empty vault's head is the seal itself, so anyone holding a copy of the empty vault can add their own files to that copy and hand it back. That's the [older-copy limit](#security-model), not a way around the seal.

Creating a vault needs the private key, so the seal can always be computed when a vault is created. There are no unsealed vaults: a vault whose chain doesn't unwrap to your seal, whoever made it, is reported as tampered.

### File block

Offsets are relative to the start of the block. The block takes 844 + L bytes.

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 16 | signature | `10 F4 E8 0C 18 72 A3 5D 30 66 CB E3 62 A5 CF 31` |
| 16 | 512 | padlocked file key K | RSA-OAEP-SHA256, K is 32 random bytes |
| 528 | 8 | contents length L | `Q<` |
| 536 | 8 | mtime | `Q<`, Unix seconds |
| 544 | 12 | name nonce | random |
| 556 | 256 | encrypted name | AES-256-GCM; UTF-8 name, zero-padded to 256 bytes |
| 812 | 16 | name tag | authenticates bytes 0–555 and the name |
| 828 | L | encrypted contents | AES-256-GCM, zero nonce |
| 828+L | 16 | contents tag | authenticates bytes 0–535 and the contents |

The keys come from K:

* `name_key = HKDF-SHA256(K, info: "rubyvault v4 name")`
* `content_key = HKDF-SHA256(K, info: "rubyvault v4 data")`
* `chain_key = HKDF-SHA256(K, info: "rubyvault v4 chain")`, see [the chain head](#the-chain-head)

The zero contents nonce is safe because every block has its own random K. The name nonce is random so that a future rename can re-encrypt the name under the same K. That's also why the mtime isn't covered by the contents tag.

## Development

```sh
bundle install
rake test      # or just `rake`
```

The test suite covers:

* round trips
* tampering
* damaged and foreign blocks
* crash safety (simulated crashes in forked processes)
* concurrent access and lock timeouts
* name handling in `extract_to`

## TODO

* `--json` output for `list` and `verify`.
* Crash-safe metadata edits.
* Recovering the rest of the vault after structural damage to a block.

## License

MIT - see [LICENSE](LICENSE).

## Contributing

It's a hobby project, and is probably never going to be widely used. But if you're interested and your name is not Jia Tan, contributions are welcome - fork & create a pull request.
