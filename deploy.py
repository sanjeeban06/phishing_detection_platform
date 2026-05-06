#!/usr/bin/env python3
"""
Deployment script for Phishing Detection Platform
"""

import os
import sys
import subprocess
import argparse

def run_command(cmd, check=True):
    """Run a shell command"""
    print(f"🚀 Running: {cmd}")
    try:
        result = subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True)
        return result.stdout
    except subprocess.CalledProcessError as e:
        print(f"❌ Command failed: {e}")
        if check:
            sys.exit(1)
        return None

def setup_environment():
    """Setup the project environment"""
    print("🔧 Setting up environment...")
    
    # Create directories
    directories = [
        'uploads',
        'static/css',
        'static/js', 
        'static/images',
        'models',
        'logs',
        'templates'
    ]
    
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
        print(f"📁 Created directory: {directory}")
    
    # Check if requirements.txt exists
    if not os.path.exists('requirements.txt'):
        print("❌ requirements.txt not found!")
        sys.exit(1)

def install_dependencies():
    """Install Python dependencies"""
    print("📦 Installing dependencies...")
    run_command('pip install -r requirements.txt')

def setup_database():
    """Setup any required databases"""
    print("🗄️  No database setup required (using in-memory storage)")

def run_tests():
    """Run basic tests"""
    print("🧪 Running basic tests...")
    
    # Test imports
    try:
        import flask
        import requests
        import numpy
        print("✅ All imports successful")
    except ImportError as e:
        print(f"❌ Import error: {e}")
        sys.exit(1)

    # Test basic functionality
    try:
        from advanced_detector import AdvancedPhishingDetector
        detector = AdvancedPhishingDetector()
        print("✅ Detector initialized successfully")
    except Exception as e:
        print(f"❌ Detector initialization failed: {e}")
        sys.exit(1)

def start_application():
    """Start the application"""
    print("🎯 Starting application...")
    print("\n📊 Phishing Detection Platform is ready!")
    print("👉 Run: python app.py")
    print("🌐 Then visit: http://localhost:5000")

def main():
    parser = argparse.ArgumentParser(description='Deploy Phishing Detection Platform')
    parser.add_argument('--skip-deps', action='store_true', help='Skip dependency installation')
    parser.add_argument('--skip-tests', action='store_true', help='Skip tests')
    
    args = parser.parse_args()
    
    print("🚀 Phishing Detection Platform Deployment")
    print("=" * 50)
    
    try:
        setup_environment()
        
        if not args.skip_deps:
            install_dependencies()
        
        setup_database()
        
        if not args.skip_tests:
            run_tests()
        
        start_application()
        
        print("\n✅ Deployment completed successfully!")
        
    except Exception as e:
        print(f"\n❌ Deployment failed: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()