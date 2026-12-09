grep -H -E 'pam_exec|pam_script|pam_python' /etc/pam.d/* 2>/dev/null | head -n 20
find /etc/pam.d /lib/security /lib64/security /usr/lib/security /usr/lib64/security /usr/lib/x86_64-linux-gnu/security -type f -mtime -30 2>/dev/null | head -n 40 | while read -r f; do st M "$f"; done
