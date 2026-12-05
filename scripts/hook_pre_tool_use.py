#!/usr/bin/env python3
"""Run the packaged hook_pre_tool_use command from a checkout."""

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from prompt_guard.hook_pre_tool_use import main

    raise SystemExit(main())
