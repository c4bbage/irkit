if has docker; then
  docker ps -aq 2>/dev/null | head -n 50 | while read -r id; do
    docker inspect --format 'I|~|{{.Id}}|~|{{.Name}}|~|{{.HostConfig.Privileged}}|~|{{.HostConfig.CapAdd}}|~|{{.HostConfig.PidMode}}|~|{{.HostConfig.NetworkMode}}|~|{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}' -- "$id" 2>/dev/null
  done
else echo "SKIP docker not found"; fi
