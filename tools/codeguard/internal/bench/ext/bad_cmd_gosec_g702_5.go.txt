package main

import (
	"net/http"
	"os/exec"
)

func contextAndTaintedName(r *http.Request) {
	// Unsafe - user-controlled command name
	bin := r.URL.Query().Get("bin")
	exec.CommandContext(r.Context(), bin, "--version").Run()
}
