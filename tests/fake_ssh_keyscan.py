#!/usr/bin/env python3
"""Nachgestelltes «ssh-keyscan» für die Tests – siehe fake_ssh.py."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fake_ssh  # noqa: E402

fake_ssh.keyscan(sys.argv[1:])
