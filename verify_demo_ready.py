#!/usr/bin/env python3
"""
VERIFICATION SCRIPT - Confirm demo data and systems are ready
Run: python verify_demo_ready.py
"""

import subprocess
import sys
import time
from pathlib import Path

def check_port(port):
    """Check if port is listening."""
    cmd = f'netstat -an | findstr {port}' if sys.platform == "win32" else f'netstat -an | grep {port}'
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return str(port) in result.stdout

def check_database():
    """Check database file exists."""
    db_path = Path("attacklens.db")
    return db_path.exists()

def print_banner():
    print("\n" + "="*70)
    print("  🎯 ATTACK LENS - DEMO READINESS CHECK")
    print("="*70 + "\n")

def print_status(name, status):
    symbol = "✅" if status else "❌"
    print(f"{symbol} {name}")

def main():
    print_banner()
    
    all_good = True
    
    # Check backend
    print("📋 CHECKING SERVICES:\n")
    backend_ok = check_port(8000)
    print_status("Backend API (port 8000)", backend_ok)
    if not backend_ok:
        print("   → Start: cd backend && python -m uvicorn app.main:socket_app --port 8000")
        all_good = False
    
    # Check frontend  
    frontend_ok = check_port(5173)
    print_status("Frontend (port 5173)", frontend_ok)
    if not frontend_ok:
        print("   → Start: cd frontend && npm run dev")
        all_good = False
    
    # Check database
    print("\n📦 CHECKING DATA:\n")
    db_ok = check_database()
    print_status("Database file exists", db_ok)
    if not db_ok:
        print("   → Run: python seed_demo_data.py (from backend/)")
        all_good = False
    
    # Summary
    print("\n" + "="*70)
    if all_good:
        print("✨ ALL SYSTEMS READY FOR DEMO! ✨")
        print("\n🚀 Next steps:")
        print("   1. Open browser: http://localhost:5173")
        print("   2. See Dashboard with metrics")
        print("   3. Click 'Assets' to show discovered services")
        print("   4. Click 'Vulnerabilities' to show findings")
        print("   5. Use JUDGE_DEMO_SCRIPT.md for talking points")
    else:
        print("⚠️  Some systems need attention before demo")
        print("\nFix items above, then run this script again.")
    print("="*70 + "\n")
    
    return 0 if all_good else 1

if __name__ == "__main__":
    sys.exit(main())
