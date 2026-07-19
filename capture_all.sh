#!/bin/bash
set -e
cd /home/claude/work/code
export DISPLAY=:99
export PYTHONPATH=/home/claude/work/code
mkdir -p /home/claude/work/screenshots

pkill Xvfb || true
sleep 1
Xvfb :99 -screen 0 900x680x24 &
sleep 2

# Tab 0: Text encryption/decryption with real demo data populated
python3 -m dna_crypto.gui --demo --tab 0 &
GUI_PID=$!
sleep 3
import -display :99 -window root /home/claude/work/screenshots/gui_01_text_tab.png
kill $GUI_PID || true
sleep 1

# Tab 1: File encryption/decryption
python3 -m dna_crypto.gui --tab 1 &
GUI_PID=$!
sleep 3
import -display :99 -window root /home/claude/work/screenshots/gui_02_file_tab.png
kill $GUI_PID || true
sleep 1

# Tab 2: Key generator
python3 -m dna_crypto.gui --tab 2 &
GUI_PID=$!
sleep 3
import -display :99 -window root /home/claude/work/screenshots/gui_03_key_tab.png
kill $GUI_PID || true

pkill Xvfb || true
echo "ALL CAPTURES DONE"
