awk -F: '{print $1 "\t" $6}' /etc/passwd 2>/dev/null | head -n 300 | while read -r u h; do
  for k in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -f "$k" ] || continue
    printf 'K\t%s\t%s\t%s\t%s\n' "$u" "$k" "$(stat -c %Y "$k" 2>/dev/null)" "$(grep -c -v -E '^[[:space:]]*(#|$)' "$k" 2>/dev/null)"
    grep -v -E '^[[:space:]]*(#|$)' "$k" 2>/dev/null | head -n 20 | awk -v u="$u" '{t=""; b=""; c=""; o=0; for (i=1; i<NF+1; i++) { if (index($i,"ssh-")==1 || index($i,"ecdsa-")==1 || index($i,"sk-")==1) { t=$i; b=$(i+1); c=$(i+2); if (1<i) o=1; break } } print "k\t" u "\t" t "\t" substr(b, length(b)-15) "\t" o "\t" c}'
  done
done
