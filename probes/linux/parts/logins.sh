who 2>/dev/null | head -n 50
if has last; then last -n 30 2>/dev/null | head -n 40; else echo "NOTE last not found"; fi
