package web

import (
	"bytes"
	"embed"
	"html/template"
	"log/slog"
	"net/http"
)

//go:embed templates/*.html static/*.css static/*.js
var assets embed.FS

var pages = template.Must(template.ParseFS(assets, "templates/*.html"))

// render executes the template into a buffer first, so a template error
// produces a clean 500 instead of a half-written page.
func render(w http.ResponseWriter, status int, name string, data any) {
	var output bytes.Buffer
	if err := pages.ExecuteTemplate(&output, name, data); err != nil {
		slog.Error("render page", "template", name, "err", err)
		http.Error(w, "Unable to render page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}
