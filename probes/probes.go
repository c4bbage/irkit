// Package probes embeds the built-in probe sources.
package probes

import "embed"

//go:embed linux
var FS embed.FS
