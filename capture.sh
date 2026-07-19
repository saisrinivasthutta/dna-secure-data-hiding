#!/bin/bash
set -e
cd /home/claude/work/code
export DISPLAY=:99
export PYTHONPATH=/home/claude/work/code

pkill Xvfb || true
sleep 1
Xvfb :99 -screen 0 900x680x24 &
sleep 2

python3 -m dna_crypto.gui &
GUI_PID=$!
sleep 3

mkdir -p /home/claude/work/screenshots
import -display :99 -window root /home/claude/work/screenshots/gui_text_tab.png

kill $GUI_PID || true
sleep 1
pkill Xvfb || true
echo "CAPTURE DONE"
