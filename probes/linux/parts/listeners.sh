if has ss; then ss -lntup 2>/dev/null | head -n 200
elif has netstat; then netstat -lntup 2>/dev/null | head -n 200
else echo "SKIP neither ss nor netstat found"; fi
