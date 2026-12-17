#!/usr/bin/env python3
"""Start r3con API Server v8.0.0."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.api import start_api_server

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="r3con API Server v8.0.0")
    parser.add_argument("--host", default="127.0.0.1", help="Host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port (default: 8080)")
    args = parser.parse_args()

    server = start_api_server(host=args.host, port=args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAPI server stopped.")
