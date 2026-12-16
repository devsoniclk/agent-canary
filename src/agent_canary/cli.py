import argparse
import os
import re
import sys
from .engine import CanaryEngine, find_canary_strings

SECRET_ENV = "AGENT_CANARY_SECRET"

def main():
    parser = argparse.ArgumentParser(description="agent-canary: Cryptographic Honeytokens for AI Agents")
    subparsers = parser.add_subparsers(dest="command")

    gen_parser = subparsers.add_parser("plant", help="Generate and plant a canary token")
    gen_parser.add_argument("name", help="Name or label for the canary")
    gen_parser.add_argument("--type", choices=["system", "api_key", "instruction"], default="system")

    check_parser = subparsers.add_parser("check", help="Inspect text or file for canary leaks")
    check_parser.add_argument("text", nargs="?", help="Text or payload to inspect")
    check_parser.add_argument("--file", help="Read the text to inspect from this file ('-' for stdin)")

    args = parser.parse_args()
    # Each run is a new process, so a random secret would make tokens from
    # "plant" impossible to verify later. Use the shared secret when set.
    env_secret = os.environ.get(SECRET_ENV)
    secret = env_secret.encode() if env_secret else None
    engine = CanaryEngine(master_secret=secret)

    if args.command == "plant":
        # "check" only finds token ids made of letters, digits and
        # underscores, so a token planted under any other name could never
        # be caught by it.
        if not re.fullmatch(r"\w+", args.name):
            gen_parser.error("name must use only letters, digits and underscores, "
                             "or 'check' cannot find the token")
        token = engine.plant(args.name, decoy_type=args.type)
        print(token)
        if secret is None:
            print(f"note: {SECRET_ENV} is not set, so this token's signature cannot be verified later",
                  file=sys.stderr)
    elif args.command == "check":
        if args.file:
            if args.file == "-":
                text = sys.stdin.read()
            else:
                with open(args.file, encoding="utf-8", errors="replace") as f:
                    text = f.read()
        elif args.text is not None:
            text = args.text
        else:
            check_parser.error("give TEXT or --file")
        found = find_canary_strings(text, secret)
        if found:
            print(f"🚨 TRIPPED! Canary tokens found: {found}")
            sys.exit(1)
        else:
            print("✅ Clean: No canary honeytokens detected.")
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
