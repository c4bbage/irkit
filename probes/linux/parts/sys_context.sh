# Resource context, read-only, under 30 lines (PRB-47): enough to tell
# "looks like an intrusion" from "the box is out of memory or sockets".
grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree|Slab|SUnreclaim|Committed_AS|CommitLimit):' /proc/meminfo 2>/dev/null | head -n 12
head -n 8 /proc/net/sockstat 2>/dev/null
echo "file-nr: $(head -n 1 /proc/sys/fs/file-nr 2>/dev/null)"
echo "loadavg: $(head -n 1 /proc/loadavg 2>/dev/null)"
