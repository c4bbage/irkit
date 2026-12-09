has() { command -v "$1" >/dev/null 2>&1; }
st() { p=$1; shift; stat -c "$p %a %U %Y %s %n" "$@" 2>/dev/null; }
