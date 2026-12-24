package main

import (
	"net/http"
	"os/exec"
)

func contextAndTaintedArg(r *http.Request) {
	// Unsafe - user-controlled argument
	ref := r.URL.Query().Get("ref")
	exec.CommandContext(r.Context(), "git", "checkout", ref).Run()
}
