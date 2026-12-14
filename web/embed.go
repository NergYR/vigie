// Package web embeds the user interface (plain HTML/CSS/JS, no build step).
package web

import "embed"

// FS holds the static files under static/.
//
//go:embed all:static
var FS embed.FS
