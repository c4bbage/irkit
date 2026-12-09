uptime 2>/dev/null
who -b 2>/dev/null
echo "proc_uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
