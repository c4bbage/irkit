package guard_test

import (
	"strings"
	"testing"

	"github.com/c4bbage/irkit/internal/guard"
	"github.com/c4bbage/irkit/internal/probe"
)

// covers: PRB-06 PRB-20 PRB-21 PRB-01 PRB-12
func TestPRB20_BuiltinProbesPassReadOnlyLint(t *testing.T) {
	all, err := probe.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 6 {
		t.Fatalf("expected at least 6 probes, got %d", len(all))
	}
	for _, p := range all {
		args := map[string]string{}
		for _, a := range p.Args {
			if a.Default == "" {
				args[a.Name] = "1"
			}
		}
		src, err := p.Build(args)
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		if len(src) > probe.MaxSize {
			t.Errorf("%s: %d bytes exceeds PRB-06 cap %d", p.Name, len(src), probe.MaxSize)
		}
		if !strings.HasPrefix(string(src), "# irkit-probe: name="+p.Name+" version=") {
			t.Errorf("%s: missing PRB-01 header", p.Name)
		}
		for _, e := range guard.LintProbe(string(src)) {
			t.Errorf("%s: %s", p.Name, e)
		}
	}
}

// covers: PRB-21 PRB-23 — each line must be rejected on its own.
func TestPRB21_LintRejectsWritesAndEscapes(t *testing.T) {
	bad := []string{
		`rm -f /tmp/x`,
		`find /tmp -name x -delete`,
		`find /tmp -exec cat {} \;`,
		`sed -i s/a/b/ /etc/hosts`,
		`echo x | tee /tmp/out`,
		`eval "$cmd"`,
		`echo x > /tmp/out`,
		`echo x >> /tmp/out`,
		`cat /etc/passwd 2>/tmp/err`,
		`$cmd -l`,
		`"$(echo rm)" -f x`,
		"x=`id`",
		`sleep 100 &`,
		`cat <<EOF`,
		`sort -o /tmp/out /etc/passwd`,
		`sort -uo /tmp/out /etc/passwd`,
		`sort "$f"`,
		`uniq /etc/passwd /tmp/out`,
		`awk '{system("id")}' /etc/passwd`,
		`awk '{print > "/tmp/x"}' /etc/passwd`,
		`awk '{print | "sh"}' /etc/passwd`,
		`awk "$prog" /etc/passwd`,
		`docker exec x id`,
		`docker rm -f x`,
		`docker inspect "$id"`,
		`dpkg --verify "$pkg"`,
		`modinfo "$m"`,
		`modinfo -F filename "$m"`,
		`modinfo -F "$field" -- "$m"`,
		`modinfo -F parm -- "$m"`,
		`modinfo -k /tmp/k -F filename -- "$m"`,
		`modinfo -b /tmp -- "$m"`,
		`modinfo -F filename -- "$m" "$n"`,
		`dpkg -- --purge "$pkg"`,
		`dpkg --purge -- "$pkg"`,
		`rpm -e -- "$pkg"`,
		`rpm -V "$pkg"`,
		`systemctl stop sshd`,
		`systemctl "$x"`,
		`ss -K dst 192.0.2.1`,
		`ip link set eth0 down`,
		`ip addr add 192.0.2.1/24 dev eth0`,
		`date -s 2020-01-01`,
		`hostname newname`,
		`crontab /tmp/x`,
		`crontab -r`,
		`journalctl --vacuum-time=1s`,
		`rpm -e bash`,
		`dpkg -i /tmp/x.deb`,
		`find "$r" -type f`,
		`find /tmp -mtime "$x"`,
		`case x in x) id;; esac`,
		`sh -c id`,
		`xargs rm`,
		`kill -9 1`,
		`chmod 777 /etc/passwd`,
		`mv /a /b`,
		`curl http://192.0.2.1/x`,
		`python3 -c 'print(1)'`,
		`echo $(rm -f /tmp/x)`,
		`echo "$(touch /tmp/x)"`,
		`cat <(id)`,
		`command id`,
		`id |& cat`,
	}
	for _, src := range bad {
		if errs := guard.LintProbe(src + "\n"); len(errs) == 0 {
			t.Errorf("lint accepted a forbidden construct: %s", src)
		}
	}
}

// covers: PRB-20 PRB-23
func TestPRB20_LintAcceptsReadOnlyForms(t *testing.T) {
	good := []string{
		`cat /etc/passwd 2>/dev/null | head -n 5`,
		`if [ -r /etc/x ]; then echo yes; else echo no; fi`,
		`for f in /etc/a /etc/b; do [ -f "$f" ] || continue; stat -c %Y "$f"; done`,
		`n=$((n+1))`,
		`x=$(readlink "/proc/$p/exe" 2>/dev/null)`,
		`find "/${r#/}" -xdev -mtime "-$ARG_days" \( -name '*.php' -o -name '*.jsp' \) 2>/dev/null`,
		`sort -rn -- "$f"`,
		`docker diff -- "$id"`,
		`dpkg --verify -- "$pkg"`,
		`rpm -Vf "/${p#/}"`,
		`awk -v f="$f" '{ if (1 < NF || $1 >= 2) print f "\t" $0 }' "$f"`,
		`echo done >&2`,
		`while read -r a b; do echo "$a"; done < /etc/passwd`,
	}
	for _, src := range good {
		if errs := guard.LintProbe(src + "\n"); len(errs) != 0 {
			t.Errorf("lint rejected a read-only form: %s\n  %v", src, errs)
		}
	}
}
