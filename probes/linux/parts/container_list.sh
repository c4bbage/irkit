if has docker; then docker ps -a --no-trunc --format 'C|~|{{.ID}}|~|{{.Image}}|~|{{.Status}}|~|{{.Names}}|~|{{.CreatedAt}}' 2>/dev/null | head -n 100
else echo "SKIP docker not found"; fi
