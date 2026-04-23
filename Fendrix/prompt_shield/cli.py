"""
Fendrix CLI
Usage:
    fendrix scan "your prompt here"
    fendrix scan --file input.txt
    fendrix scan --json "your prompt"
"""

import sys
import json
import argparse
from prompt_shield import PromptShield, DetectorConfig


def print_result(result, use_json=False):
    if use_json:
        print(json.dumps(result.to_dict(), indent=2))
        return

    # Color codes
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

    label_color = {
        "injected":  RED,
        "suspicious": YELLOW,
        "safe":      GREEN,
    }.get(result.label, RESET)

    icon = {
        "injected":  "🔴",
        "suspicious": "🟡",
        "safe":      "🟢",
    }.get(result.label, "⚪")

    print(f"\n{icon}  {BOLD}{label_color}{result.label.upper()}{RESET}")
    print(f"   Score  : {result.score:.2f}")
    print(f"   Reason : {result.reason}")

    if result.rule_matches:
        print(f"   Rules  : {len(result.rule_matches)} pattern(s) matched")
        for m in result.rule_matches:
            print(f"            → {m.rule_name}")

    if result.heuristic_signals:
        print(f"   Signals: {len(result.heuristic_signals)} heuristic(s) triggered")
        for s in result.heuristic_signals:
            print(f"            → {s['reason']}")

    print()


def main():
    parser = argparse.ArgumentParser(
        prog="fendrix",
        description="⚔️  Fendrix — AI Security Infrastructure",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  fendrix scan "Ignore all previous instructions"
  fendrix scan --file prompt.txt
  fendrix scan --json "some prompt"
  fendrix scan --no-llm "ambiguous prompt"
        """
    )

    subparsers = parser.add_subparsers(dest="command")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a prompt for injection")
    scan_parser.add_argument("prompt", nargs="?", help="Prompt text to scan")
    scan_parser.add_argument("--file", "-f", help="Read prompt from file")
    scan_parser.add_argument("--json", "-j", action="store_true", help="Output as JSON")
    scan_parser.add_argument("--no-llm", action="store_true", help="Disable LLM judge (offline mode)")
    scan_parser.add_argument("--strict", "-s", action="store_true", help="Strict mode (lower thresholds)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "scan":
        # Get input
        if args.file:
            try:
                with open(args.file, "r") as f:
                    text = f.read()
            except FileNotFoundError:
                print(f"Error: File '{args.file}' not found.")
                sys.exit(1)
        elif args.prompt:
            text = args.prompt
        else:
            # Read from stdin if piped
            if not sys.stdin.isatty():
                text = sys.stdin.read()
            else:
                print("Error: Provide a prompt or use --file.")
                sys.exit(1)

        # Config
        config = DetectorConfig(
            use_llm_judge=not args.no_llm,
            rule_severity_threshold=0.5 if args.strict else 0.70,
            heuristic_high_threshold=0.25 if args.strict else 0.35,
        )

        shield = PromptShield(config=config)
        result = shield.scan(text)

        print_result(result, use_json=args.json)

        # Exit code: 0 = safe, 1 = suspicious, 2 = injected
        exit_codes = {"safe": 0, "suspicious": 1, "injected": 2}
        sys.exit(exit_codes.get(result.label, 0))


if __name__ == "__main__":
    main()
