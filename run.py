"""
Main Entrypoint for SentinelAI — AI-Based Network Intrusion Detection System.

Usage:
    .venv\\Scripts\\python.exe run.py
"""

import config
from app import create_app

app = create_app()

if __name__ == "__main__":
    print("=" * 72)
    print("  SentinelAI — AI-Based Network Intrusion Detection System (NIDS)")
    print(f"  Dashboard URL : http://{config.HOST}:{config.PORT}")
    print("  Capture Mode  : Passive Safe Monitoring (Read-Only, Never Blocks)")
    print("=" * 72)
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG, threaded=True)
