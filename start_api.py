#!/usr/bin/env python3
"""
UserProtect API Startup Script
Configurable launcher for the UserProtect API
"""

import os
import sys
import argparse
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description='Start UserProtect API')
    parser.add_argument('--host', default='0.0.0.0', help='Host to bind to (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, default=8000, help='Port to bind to (default: 8000)')
    parser.add_argument('--reload', action='store_true', help='Enable auto-reload for development')
    parser.add_argument('--workers', type=int, default=1, help='Number of worker processes')
    parser.add_argument('--log-level', default='info', choices=['critical', 'error', 'warning', 'info', 'debug'], help='Log level')
    parser.add_argument('--config', help='Path to .env config file')
    
    args = parser.parse_args()
    
    # Set environment variables from command line args
    os.environ['HOST'] = args.host
    os.environ['PORT'] = str(args.port)
    os.environ['RELOAD'] = 'true' if args.reload else 'false'
    
    # Load custom config file if specified
    if args.config:
        config_path = Path(args.config)
        if config_path.exists():
            from dotenv import load_dotenv
            load_dotenv(config_path)
            print(f"Loaded configuration from {config_path}")
        else:
            print(f"Warning: Config file {config_path} not found")
    
    # Import and run the app
    try:
        import uvicorn
        from src.userprotect.main import app
        
        print(f"Starting UserProtect API...")
        print(f"Host: {args.host}")
        print(f"Port: {args.port}")
        print(f"Workers: {args.workers}")
        print(f"Log Level: {args.log_level}")
        print(f"Reload: {args.reload}")
        print("-" * 50)
        
        uvicorn.run(
            "src.userprotect.main:app",
            host=args.host,
            port=args.port,
            reload=args.reload,
            workers=args.workers if not args.reload else 1,
            log_level=args.log_level
        )
        
    except ImportError as e:
        print(f"Error: Missing dependencies. Run 'pip install -r requirements.txt'")
        sys.exit(1)
    except Exception as e:
        print(f"Error starting server: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()