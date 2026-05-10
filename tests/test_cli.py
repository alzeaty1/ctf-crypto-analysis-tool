import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "tool.py", *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def test_cli_xor_bruteforce_json() -> None:
    plaintext = b"hello from a cli smoke test"
    ciphertext = bytes(byte ^ ord("X") for byte in plaintext).hex()
    completed = run_cli("xor", "--hex", ciphertext, "--bruteforce", "--keylen", "1", "--top", "1", "--json")
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload[0]["key"] == "X"
    assert "cli smoke" in payload[0]["plaintext_preview"]


def test_cli_analyze_repeated_blocks_json() -> None:
    completed = run_cli("analyze", "samples/ecb_repeated_blocks.hex", "--json")
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert any(item["mode"] == "ecb-detection" for item in payload)


def test_cli_output_file(tmp_path: Path) -> None:
    output = tmp_path / "results.json"
    completed = run_cli(
        "xor",
        "--file",
        "samples/single_byte_xor.hex",
        "--format",
        "hex",
        "--bruteforce",
        "--keylen",
        "1",
        "--top",
        "1",
        "--output",
        str(output),
        "--json",
    )
    assert completed.returncode == 0, completed.stderr
    assert output.exists()
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload[0]["key"] == "X"
