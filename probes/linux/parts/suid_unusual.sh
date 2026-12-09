find /tmp /var/tmp /dev/shm /home /root /opt /usr/local /var/www /srv -xdev -type f -perm -4000 2>/dev/null | head -n 100 | while read -r f; do st U "$f"; done
