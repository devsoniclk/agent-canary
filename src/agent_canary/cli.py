import argparse
import sys
from .engine import CanaryEngine

def main():
    parser = argparse.ArgumentParser(description="agent-canary: Cryptographic Honeytokens for AI Agents")
    subparsers = parser.add_subparsers(dest="command")

    gen_parser = subparsers.add_parser("plant", help="Generate and plant a canary token")
    gen_parser.add_argument("name", help="Name or label for the canary")
    gen_parser.add_argument("--type", choices=["system", "api_key", "instruction"], default="system")

    check_parser = subparsers.add_parser("check", help="Inspect text or file for canary leaks")
    check_parser.add_argument("text", help="Text or payload to inspect")

    args = parser.parse_args()
    engine = CanaryEngine()

    if args.command == "plant":
        token = engine.plant(args.name, decoy_type=args.type)
        print(token)
    elif args.command == "check":
        leaks = engine.inspect(args.text)
        if leaks:
            print(f"🚨 TRIPPED! Leaks found: {leaks}")
            sys.exit(1)
        else:
            print("✅ Clean: No canary honeytokens detected.")
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
