package web

import (
	_ "embed"
	"net/http"
)

//go:embed assets/index.html
var indexHTML []byte

// The portal is one file, embedded at compile time: no assets directory, no
// CDN, no build step. The binary you copy to another machine is the whole app.
func serveUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "text/html; charset=utf-8")
	w.Header().Set("cache-control", "no-store")
	w.Write(indexHTML)
}
