# Modular Crypto Analysis CLI

Educational cryptography analysis toolkit for defensive learning, CTF-style labs, and authorized environments.

The project is intentionally modular: cipher modules return structured results, while the CLI handles decoding, display, progress bars, logging, and JSON export. XOR is implemented first because it appears often in beginner and intermediate cryptography labs.

## Install

```powershell
py -m pip install -r requirements.txt
```

If your Python launcher is named `python`, use `python -m pip install -r requirements.txt`.

You can also install the CLI command locally:

```powershell
python -m pip install -e .
ctf-crypto examples
```

## Examples

The simple path is to run the one tool and choose from the menu:

```powershell
python tool.py
```

You can also print ready-made commands:

```powershell
python tool.py examples
```

Known-key XOR decrypt:

```powershell
python tool.py xor --hex 0c303d78292d313b33783a2a372f36783e372078322d35282b78372e3d2a782c303d7834392221783c373f76 --key X
```

Single-byte XOR brute force:

```powershell
python tool.py xor --file samples/single_byte_xor.hex --format hex --bruteforce --keylen 1
```

Repeating-key XOR brute force with Base64 input:

```powershell
python tool.py xor --file samples/repeating_key_xor.base64 --format base64 --bruteforce --max-keylen 4 --top 5
```

Known-plaintext assistance:

```powershell
python tool.py xor --file samples/repeating_key_xor.hex --format hex --known-plaintext "This" --keylen 3 --offset 0
```

Generic analysis with ECB-style repeated-block detection:

```powershell
python tool.py analyze samples/ecb_repeated_blocks.hex
```

Save JSON results:

```powershell
python tool.py xor --file samples/single_byte_xor.hex --format hex --bruteforce --keylen 1 --output results.json
```

## Project Layout

```text
ciphers/      Cipher plugins and registry
analysis/     English scoring, entropy, frequency, repeated-block checks
utils/        Encoding, formatting, logging, IO, shared result models
samples/      Small reusable ciphertext examples
tests/        Unit and CLI smoke tests
tool.py       CLI entrypoint
```

## Design Notes

- Every cipher module implements `encrypt()`, `decrypt()`, `brute_force()`, and `analyze()`.
- The CLI works with bytes internally so hex, Base64, text, and binary files can share the same cipher logic.
- Repeating-key XOR recovery uses column scoring plus beam search. This is practical for labs and avoids pretending that exhaustive `256^N` brute force is reasonable for larger keys.
- English scoring is heuristic. It ranks candidates; it does not prove a plaintext is correct.
- Repeated 16-byte blocks are a strong hint for ECB-mode encryption, especially when the ciphertext has many identical blocks.

## Sample Ciphertexts

- `samples/single_byte_xor.hex`: plaintext encrypted with single-byte key `X`.
- `samples/repeating_key_xor.base64`: plaintext encrypted with repeating key `ICE`.
- `samples/repeating_key_xor.hex`: the same repeating-key sample in hex.
- `samples/ecb_repeated_blocks.hex`: repeated 16-byte blocks for ECB detection practice.

## Future Improvements

- Add Caesar, ROT, Vigenere, and substitution cipher modules.
- Add AES-ECB detection over many files with ranking.
- Add multiprocessing for larger brute-force search spaces.
- Add an interactive shell mode.
- Add optional FastAPI endpoints for local lab dashboards.
- Add language profiles beyond English.
- Add crib-dragging views for many-time pad exercises.
