# Third-party source notices

## rx-chef

This distribution includes modified portions of [rx-chef by Michael Weiss](https://github.com/MichaelWeissDEV/rx-chef/tree/0101130f1f8118a4f35e50ebf823cadaf77e4766), revision `0101130f1f8118a4f35e50ebf823cadaf77e4766`, under the [Apache License, Version 2.0](licenses/rx-chef-Apache-2.0.txt).

The [source inventory](rx-chef-review.csv) identifies the operation files used in rows marked `extracted`. The adapted files live in `src/operations/ported/` and include shared Protobuf support and the GOST MAC helper from `src/operations/gost_mac.rs`. Some examples, public certificate data and test vectors also derive from that revision. Original author and attribution comments are retained where applicable.

Modifications include extracting transforms from the upstream framework, integrating local typed settings, error handling and resource checks, sharing local utilities, revising parsing and encoding behavior, and adding examples and regression tests. The additional local adaptations include explicit key handling, signature validation, work-factor limits, generated sample data, and RustCrypto backends. No upstream executable or registry is required.

## CyberChef

The upstream operation headers credit [CyberChef by GCHQ](https://github.com/gchq/CyberChef), Crown Copyright, licensed under the Apache License, Version 2.0. The [license text](licenses/rx-chef-Apache-2.0.txt) accompanies this distribution. Keep these notices and the license text with redistributed copies of the adapted code.

Other Rust package dependencies are listed in `Cargo.lock` and retain their respective licenses.

## Public keys, disassembly and OCR

The local RSA and OpenPGP modules also adapt `src/rsa_backend.rs` and `src/operations/pgp.rs` from the pinned revision. Changes include strict signature results, private RSA key conversion, bounded OpenPGP output, validation of historical rotor parameters, and a local Tesseract CLI adapter. The disposable RSA and OpenPGP fixtures were generated with OpenSSL and GnuPG.

The [licenses directory](licenses/) includes notices for OpenSSL, rust-openssl, Capstone, its LLVM-derived components and Rust bindings, and Sequoia OpenPGP. Sequoia OpenPGP 2.3.0 is linked under LGPL-2.0-or-later. Its [library source](https://crates.io/crates/sequoia-openpgp/2.3.0) can be replaced via Cargo's patch mechanism. The archive includes the application sources and lockfile for rebuilding and relinking. Tesseract is an external program installed separately. MD6 uses the [md6 Rust package](licenses/md6.txt) and its [C reference implementation](licenses/md6-reference.txt).

## Fourth batch

The source inventory also covers the CipherSaber2 shared routine, Flask serialization and comparison helpers, the static script decoder, media validation, request construction, sleep, jaq filter evaluation and YARA match formatting. Local changes include bounded costs and sizes, non-echoing verification, constant-time signature comparison, support for compressed payloads, a restricted path grammar, explicit network consent, and a separate scanner process. Test vectors for password verification, CipherSaber2 and inert script decoding derive from the pinned rx-chef revision.

The Windows package includes [YARA-X v1.25.0](https://github.com/VirusTotal/yara-x/releases/tag/v1.25.0) under the [YARA-X license](licenses/yara-x.txt). The x86_64-pc-windows-msvc archive SHA-256 is `9798c3bcb81652df005f00b9b72e92732c998e925a2973dbd2558ad6f5ccc0ea`. The bundled yr.exe SHA-256 is `0bcbc58048bef61b7a6a37602d68fdf2d23780bc1cf35abc25aaa3e4678979ec`. The jaq libraries and reqwest are linked through Cargo.lock. No rx-chef package is linked.
