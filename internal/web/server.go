package web

import "net/http"

func Serve(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", serveUI)
	mux.HandleFunc("POST /api/scan", startScan)
	mux.HandleFunc("GET /api/scans", listScans)
	mux.HandleFunc("GET /api/scan/{id}", pollScan)
	mux.HandleFunc("GET /api/scan/{id}/export", exportScan)
	return http.ListenAndServe(addr, mux)
}
