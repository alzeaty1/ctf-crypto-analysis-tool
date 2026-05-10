#!/usr/bin/env python3
"""Educational cryptography analysis CLI for CTF-style weak ciphers."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from analysis.blocks import find_repeated_blocks, repeated_block_ratio
from analysis.entropy import shannon_entropy
from analysis.scoring import confidence_label, english_score, printable_ratio
from ciphers.registry import register_cipher
from ciphers.xor import XorCipher
from utils.encoding import DecodedInput, EncodingError, decode_base64, decode_by_format, decode_hex, detect_input
from utils.formatting import print_error, print_results, progress_context, save_results
from utils.io import read_bytes
from utils.logging_config import configure_logging
from utils.models import AnalysisResult, safe_text

LOGGER = logging.getLogger(__name__)

EXAMPLE_COMMANDS = [
    (
        "Known-key XOR",
        "python tool.py xor --file samples/single_byte_xor.hex --format hex --key X",
    ),
    (
        "Single-byte XOR brute force",
        "python tool.py xor --file samples/single_byte_xor.hex --format hex --bruteforce --keylen 1",
    ),
    (
        "Repeating-key XOR brute force",
        "python tool.py xor --file samples/repeating_key_xor.base64 --format base64 --bruteforce --max-keylen 4",
    ),
    (
        "Known-plaintext XOR help",
        'python tool.py xor --file samples/repeating_key_xor.hex --format hex --known-plaintext "This" --keylen 3 --offset 0',
    ),
    (
        "Generic analysis and ECB detection",
        "python tool.py analyze samples/ecb_repeated_blocks.hex",
    ),
]


def add_output_args(parser: argparse.ArgumentParser) -> None:
    """Attach common output/logging flags to a parser."""

    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument("--output", help="Save results to a JSON file.")
    parser.add_argument("--top", type=int, default=5, help="Number of candidates to show.")
    parser.add_argument("--verbose", action="store_true", help="Enable informational logging.")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging and tracebacks.")


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser."""

    parser = argparse.ArgumentParser(
        description=(
            "Educational cryptography analysis toolkit for authorized labs, "
            "CTFs, and defensive learning."
        )
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("interactive", help="Open a simple guided menu.")
    subparsers.add_parser("examples", help="Show ready-to-run example commands.")

    xor_parser = subparsers.add_parser("xor", help="Analyze single-byte and repeating-key XOR.")
    xor_parser.add_argument("--base64", dest="base64_text", metavar="CIPHERTEXT", help="Base64 ciphertext.")
    xor_parser.add_argument("--hex", dest="hex_text", metavar="CIPHERTEXT", help="Hex ciphertext.")
    xor_parser.add_argument("--text", dest="raw_text", metavar="TEXT", help="Raw text ciphertext.")
    xor_parser.add_argument("--file", metavar="PATH", help="Read ciphertext from a file.")
    xor_parser.add_argument(
        "--format",
        choices=("auto", "raw", "text", "base64", "hex"),
        default="auto",
        help="Input format for --file and --compare files.",
    )
    xor_parser.add_argument(
        "--compare",
        nargs="+",
        metavar="PATH",
        help="Compare multiple ciphertext files that may reuse the same XOR key.",
    )
    xor_parser.add_argument("--key", help="Known XOR key as UTF-8 text.")
    xor_parser.add_argument("--key-hex", help="Known XOR key as hex bytes.")
    xor_parser.add_argument("--bruteforce", action="store_true", help="Try to recover likely short XOR keys.")
    xor_parser.add_argument("--min-keylen", type=int, default=1, help="Minimum repeating-key length.")
    xor_parser.add_argument("--max-keylen", type=int, default=4, help="Maximum repeating-key length.")
    xor_parser.add_argument("--keylen", type=int, help="Force one exact key length.")
    xor_parser.add_argument("--beam-width", type=int, default=8, help="Beam width for repeating-key recovery.")
    xor_parser.add_argument("--known-plaintext", help="Known plaintext crib as UTF-8 text.")
    xor_parser.add_argument("--known-plaintext-hex", help="Known plaintext crib as hex bytes.")
    xor_parser.add_argument("--offset", type=int, help="Known plaintext offset in the ciphertext.")
    add_output_args(xor_parser)

    analyze_parser = subparsers.add_parser("analyze", help="Run generic ciphertext heuristics.")
    analyze_parser.add_argument("source", help="Ciphertext file path or literal text.")
    analyze_parser.add_argument(
        "--block-size",
        type=int,
        default=16,
        help="Block size used for repeated-block detection.",
    )
    analyze_parser.add_argument(
        "--deep",
        action="store_true",
        help="Run broader cipher hints such as longer XOR key guesses.",
    )
    add_output_args(analyze_parser)

    return parser


def print_examples() -> None:
    """Print compact usage examples."""

    print("Ready-to-run examples:\n")
    for title, command in EXAMPLE_COMMANDS:
        print(f"{title}:")
        print(f"  {command}\n")


def _ask(prompt: str, default: str | None = None) -> str:
    """Read a small interactive prompt with an optional default."""

    suffix = f" [{default}]" if default is not None else ""
    value = input(f"{prompt}{suffix}: ").strip()
    if not value and default is not None:
        return default
    return value


def _interactive_xor_bruteforce() -> list[str]:
    path = _ask("Ciphertext file", "samples/single_byte_xor.hex")
    input_format = _ask("Format (auto/raw/text/base64/hex)", "hex")
    max_keylen = _ask("Max key length", "4")
    top = _ask("How many results", "5")
    return [
        "xor",
        "--file",
        path,
        "--format",
        input_format,
        "--bruteforce",
        "--max-keylen",
        max_keylen,
        "--top",
        top,
    ]


def _interactive_xor_known_key() -> list[str]:
    path = _ask("Ciphertext file", "samples/single_byte_xor.hex")
    input_format = _ask("Format (auto/raw/text/base64/hex)", "hex")
    key = _ask("Known key", "X")
    return ["xor", "--file", path, "--format", input_format, "--key", key]


def _interactive_analyze() -> list[str]:
    source = _ask("Ciphertext file or literal text", "samples/ecb_repeated_blocks.hex")
    return ["analyze", source]


def run_interactive() -> int:
    """Open a guided menu for users who do not want to remember flags."""

    print("Crypto Analysis Tool")
    print("Use this only for defensive education, CTFs, and authorized labs.\n")
    print("1. XOR brute force")
    print("2. XOR decrypt with known key")
    print("3. Generic analyze / ECB detection")
    print("4. Show examples")
    print("5. Exit\n")

    choice = _ask("Choose", "1")
    if choice == "1":
        argv = _interactive_xor_bruteforce()
    elif choice == "2":
        argv = _interactive_xor_known_key()
    elif choice == "3":
        argv = _interactive_analyze()
    elif choice == "4":
        print_examples()
        return 0
    elif choice == "5":
        return 0
    else:
        print_error("Unknown choice")
        return 1

    print(f"\nRunning: python tool.py {' '.join(argv)}\n")
    parser = build_parser()
    args = parser.parse_args(argv)
    return run(args)


def decode_key(args: argparse.Namespace) -> bytes | None:
    """Decode mutually exclusive known-key flags."""

    if args.key is not None and args.key_hex is not None:
        raise ValueError("Use either --key or --key-hex, not both")
    if args.key is not None:
        return args.key.encode("utf-8")
    if args.key_hex is not None:
        return decode_hex(args.key_hex)
    return None


def decode_known_plaintext(args: argparse.Namespace) -> bytes | None:
    """Decode mutually exclusive known-plaintext flags."""

    if args.known_plaintext is not None and args.known_plaintext_hex is not None:
        raise ValueError("Use either --known-plaintext or --known-plaintext-hex, not both")
    if args.known_plaintext is not None:
        return args.known_plaintext.encode("utf-8")
    if args.known_plaintext_hex is not None:
        return decode_hex(args.known_plaintext_hex)
    return None


def load_xor_ciphertext(args: argparse.Namespace) -> bytes:
    """Load ciphertext bytes for the xor command."""

    sources = [
        args.base64_text is not None,
        args.hex_text is not None,
        args.raw_text is not None,
        args.file is not None,
    ]
    if sum(sources) != 1:
        raise ValueError("Provide exactly one input source: --base64, --hex, --text, or --file")

    if args.base64_text is not None:
        return decode_base64(args.base64_text)
    if args.hex_text is not None:
        return decode_hex(args.hex_text)
    if args.raw_text is not None:
        return args.raw_text.encode("utf-8")

    raw = read_bytes(args.file)
    return decode_by_format(raw, args.format).data


def load_compare_ciphertexts(args: argparse.Namespace) -> tuple[list[bytes], list[str]]:
    """Load ciphertext files for same-key comparison."""

    if any(
        value is not None
        for value in (
            args.base64_text,
            args.hex_text,
            args.raw_text,
            args.file,
            args.key,
            args.key_hex,
            args.known_plaintext,
            args.known_plaintext_hex,
        )
    ) or args.bruteforce:
        raise ValueError("--compare cannot be combined with single-input, known-key, or brute-force options")

    ciphertexts = [decode_by_format(read_bytes(path), args.format).data for path in args.compare]
    labels = [Path(path).name for path in args.compare]
    return ciphertexts, labels


def handle_xor(args: argparse.Namespace) -> list[AnalysisResult]:
    """Execute the xor subcommand."""

    cipher = XorCipher()

    if args.compare:
        ciphertexts, labels = load_compare_ciphertexts(args)
        return cipher.compare_same_key(ciphertexts, labels)

    data = load_xor_ciphertext(args)
    key = decode_key(args)
    known_plaintext = decode_known_plaintext(args)

    if key is not None:
        return [cipher.decrypt_result(data, key)]

    if args.bruteforce or known_plaintext is not None:
        total = 1 if args.keylen else args.max_keylen - args.min_keylen + 1
        progress_enabled = not args.json and total > 1
        with progress_context(progress_enabled, total, "Brute forcing XOR keys") as progress:
            task_id = progress.add_task("Brute forcing XOR keys", total=total)

            def advance(amount: int) -> None:
                progress.update(task_id, advance=amount)

            return cipher.brute_force(
                data,
                min_keylen=args.min_keylen,
                max_keylen=args.max_keylen,
                keylen=args.keylen,
                beam_width=args.beam_width,
                top=args.top,
                known_plaintext=known_plaintext,
                known_plaintext_offset=args.offset,
                progress_callback=advance,
            )

    return cipher.analyze(data, top=args.top)


def load_analyze_source(source: str) -> DecodedInput:
    """Load a source argument for generic analysis."""

    path = Path(source)
    if path.exists():
        raw = read_bytes(path)
        try:
            return detect_input(raw.decode("utf-8"))
        except UnicodeDecodeError:
            return DecodedInput(raw, "raw", "binary file; using raw bytes")

    if path.suffix or "\\" in source or "/" in source:
        raise FileNotFoundError(f"File not found: {source}")

    return detect_input(source)


def handle_analyze(args: argparse.Namespace) -> list[AnalysisResult]:
    """Execute the generic analyze subcommand."""

    decoded = load_analyze_source(args.source)
    data = decoded.data
    if not data:
        raise ValueError("Input is empty")

    repeated_blocks = find_repeated_blocks(data, args.block_size)
    repeat_ratio = repeated_block_ratio(data, args.block_size)
    readability = english_score(data)

    results = [
        AnalysisResult(
            cipher="analysis",
            mode="summary",
            score=readability,
            confidence=confidence_label(readability),
            plaintext_preview=safe_text(data),
            metadata={
                "input_encoding": decoded.encoding,
                "encoding_notes": decoded.notes,
                "length_bytes": len(data),
                "entropy": round(shannon_entropy(data), 4),
                "printable_ratio": round(printable_ratio(data), 4),
                "block_size": args.block_size,
                "repeated_block_ratio": round(repeat_ratio, 4),
                "repeated_block_count": len(repeated_blocks),
            },
        )
    ]

    if repeated_blocks:
        score = min(100.0, 60.0 + repeat_ratio * 100)
        results.append(
            AnalysisResult(
                cipher="aes",
                mode="ecb-detection",
                score=score,
                confidence=confidence_label(score),
                plaintext_preview="Repeated fixed-size blocks detected.",
                metadata={
                    "block_size": args.block_size,
                    "repeated_blocks": [
                        {
                            "block_hex": block.block_hex,
                            "count": block.count,
                            "positions": block.positions,
                        }
                        for block in repeated_blocks[:10]
                    ],
                },
            )
        )

    xor_max_keylen = 4 if args.deep else 2
    results.extend(XorCipher().analyze(data, max_keylen=xor_max_keylen, top=min(args.top, 3)))
    return results[: max(args.top, 1) + 2]


def run(args: argparse.Namespace) -> int:
    """Run a parsed command and handle output."""

    configure_logging(getattr(args, "verbose", False), getattr(args, "debug", False))
    register_cipher(XorCipher())

    if args.command == "xor":
        results = handle_xor(args)
    elif args.command == "analyze":
        results = handle_analyze(args)
    elif args.command == "examples":
        print_examples()
        return 0
    elif args.command == "interactive":
        return run_interactive()
    else:
        raise ValueError(f"Unsupported command: {args.command}")

    if args.output:
        save_results(args.output, results)
        LOGGER.info("Saved results to %s", args.output)

    print_results(results, json_mode=args.json)
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""

    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        return run_interactive()

    args = parser.parse_args(argv)
    try:
        return run(args)
    except (EncodingError, FileNotFoundError, ValueError) as exc:
        if getattr(args, "debug", False):
            LOGGER.exception("Command failed")
        print_error(str(exc))
        return 1
    except KeyboardInterrupt:
        print_error("Interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
