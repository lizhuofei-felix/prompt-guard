"""Command-line entry point for the scanner and hook."""

import argparse

from . import hook_pre_tool_use, scan


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="prompt-guard", description="Scan untrusted files for hidden text and prompt injection."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help=scan.DESCRIPTION, description=scan.DESCRIPTION)
    scan.add_arguments(scan_parser)
    scan_parser.set_defaults(run=scan.run)
    hook_parser = commands.add_parser(
        "hook", help=hook_pre_tool_use.DESCRIPTION, description=hook_pre_tool_use.DESCRIPTION
    )
    hook_pre_tool_use.add_arguments(hook_parser)
    hook_parser.set_defaults(run=hook_pre_tool_use.run)
    args = parser.parse_args()
    return args.run(args)
