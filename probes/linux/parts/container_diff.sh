if has docker; then
  docker ps -aq 2>/dev/null | head -n 20 | while read -r id; do
    docker diff -- "$id" 2>/dev/null | head -n 40 | awk -v id="$id" '{print "D\t" id "\t" $0}'
  done
else echo "SKIP docker not found"; fi
