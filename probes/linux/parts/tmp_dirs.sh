find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f -perm -100 2>/dev/null | head -n 100 | while read -r f; do st X "$f"; done
find /tmp /var/tmp /dev/shm -xdev -mindepth 1 -maxdepth 3 -name '.*' 2>/dev/null | head -n 100 | while read -r f; do st H "$f"; done
echo "COUNT $(find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f 2>/dev/null | wc -l)"
