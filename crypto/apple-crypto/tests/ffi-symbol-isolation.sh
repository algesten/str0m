#!/usr/bin/env bash
set -euo pipefail

repo="$(git rev-parse --show-toplevel)"
mkdir -p "$repo/target"
scratch="$repo/target/str0m-ffi-isolation.$$"
mkdir "$scratch"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/copy" "$scratch/probe/src/bin"
git -C "$repo" archive HEAD | tar -xf - -C "$scratch/copy"
# Keep git apply rooted in the fixture, not the enclosing worktree.
git init --quiet "$scratch/copy"
# Include tracked worktree changes so the fixture also tests fixes before commit.
git -C "$repo" diff --binary HEAD > "$scratch/worktree.patch"
if [[ -s "$scratch/worktree.patch" ]]; then
  git -C "$scratch/copy" apply --binary "$scratch/worktree.patch"
fi
# Newly added bridge sources must also be tested before they are committed.
cp "$repo"/crypto/apple-crypto/swift/Sources/Str0mCryptoKit/*.swift \
  "$scratch/copy/crypto/apple-crypto/swift/Sources/Str0mCryptoKit/"
# Include the Rust bridge before its rename has been staged.
cp "$repo/crypto/apple-crypto/src/platform_crypto.rs" \
  "$scratch/copy/crypto/apple-crypto/src/platform_crypto.rs"
cp "$repo/Cargo.lock" "$scratch/probe/Cargo.lock"

# Simulate a second independently sourced release with a different private ABI:
# its Swift bridge complements the digest and its Rust wrapper reverses that
# encoding. Both releases still implement the same public SHA-256 operation.
python3 - "$repo" "$scratch" <<'PY'
import json
import re
import sys
from pathlib import Path

repo, scratch = map(Path, sys.argv[1:])
copy = scratch / "copy"
for relative in ["crypto/apple-crypto/Cargo.toml", "crates/proto/Cargo.toml"]:
    path = copy / relative
    text = path.read_text()
    pattern = r'(?m)^version = "(\d+)\.(\d+)\.(\d+)"$'
    text, count = re.subn(
        pattern,
        lambda match: 'version = "{}.{}.{}"'.format(
            match[1], match[2], int(match[3]) + 1
        ),
        text,
        count=1,
    )
    assert count == 1
    path.write_text(text)

path = copy / "crypto/apple-crypto/swift/Sources/Str0mCryptoKit/CryptoKit.swift"
text = path.read_text()
old = '''        SHA256.hash(data: data).withUnsafeBytes {
            output.copyMemory(from: $0.baseAddress!, byteCount: 32)
        }
'''
new = old + '''        for index in 0..<32 {
            let byte = output.load(fromByteOffset: index, as: UInt8.self)
            output.storeBytes(of: byte ^ 0xff, toByteOffset: index, as: UInt8.self)
        }
'''
assert text.count(old) == 1
path.write_text(text.replace(old, new, 1))

path = copy / "crypto/apple-crypto/src/platform_crypto.rs"
text = path.read_text()
old = '''pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    digest(data)
}'''
new = '''pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut digest: [u8; 32] = digest(data);
    for byte in &mut digest { *byte ^= 0xff; }
    digest
}'''
assert text.count(old) == 1
path.write_text(text.replace(old, new, 1))

probe = scratch / "probe"
original = json.dumps(str(repo / "crypto/apple-crypto"))
other = json.dumps(str(copy / "crypto/apple-crypto"))
(probe / "Cargo.toml").write_text(f'''[package]
name = "str0m-ffi-isolation-test"
version = "0.1.0"
edition = "2024"

[workspace]

[dependencies]
original = {{ package = "str0m-apple-crypto", path = {original} }}
other = {{ package = "str0m-apple-crypto", path = {other} }}
''')
check = '''let provider = PROVIDER::default_provider();
    let actual = provider.sha256_provider.sha256(b"abc");
    assert_eq!(actual[0], 0xba);
    let mut block = [0; 16];
    provider.srtp_provider.srtp_aes_128_ecb_round(&[0; 16], &[0; 16], &mut block);
    assert_eq!(block, [
        0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b,
        0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b, 0x2e,
    ]);
    provider.srtp_provider.srtp_aes_256_ecb_round(&[0; 32], &[0; 16], &mut block);
    assert_eq!(block, [
        0xdc, 0x95, 0xc0, 0x78, 0xa2, 0x40, 0x89, 0x89,
        0xad, 0x48, 0xa2, 0x14, 0x92, 0x84, 0x20, 0x87,
    ]);
    let cert = provider.dtls_provider.generate_certificate().unwrap();
    let crypto = PROVIDER::dimpl_crypto_provider();
    let mut key = crypto.key_provider.load_private_key(&cert.private_key).unwrap();
    assert!(!key.supported_hash_algorithms().is_empty());
    let mut signature = Default::default();
    let hash = key.hash_algorithm();
    key.sign(b"probe", hash, &mut signature).unwrap();
    crypto.signature_verification.verify_signature(
        &cert.certificate, b"probe", &signature, hash, key.algorithm()
    ).unwrap();
    let mut random = [0; 32];
    crypto.secure_random.fill(&mut random).unwrap();
    assert_ne!(random, [0; 32]);
    for group in crypto.kx_groups {
        let client = group.start_exchange(Default::default()).unwrap();
        let mut public = Default::default();
        let mut server_secret = Default::default();
        let encapsulation = group.complete_exchange(
            client.pub_key(), &mut public, &mut server_secret
        );
        if client.pub_key().len() <= 97 {
            assert!(encapsulation.is_err());
            let server = group.start_exchange(Default::default()).unwrap();
            public.extend_from_slice(server.pub_key());
            server.complete(client.pub_key(), &mut server_secret).unwrap();
        } else {
            encapsulation.unwrap();
        }
        let mut client_secret = Default::default();
        client.complete(&public, &mut client_secret).unwrap();
        assert_eq!(client_secret.as_ref(), server_secret.as_ref());
    }'''
for name, providers in [("original", ["original"]), ("other", ["other"]),
                        ("both", ["original", "other"])]:
    body = "\n    ".join(check.replace("PROVIDER", item) for item in providers)
    (probe / "src/bin" / (name + ".rs")).write_text("fn main() {\n    " + body + "\n}\n")
PY

export CARGO_TARGET_DIR="$scratch/target"
for binary in original other both; do
  cargo run --offline --manifest-path "$scratch/probe/Cargo.toml" --bin "$binary"
done
