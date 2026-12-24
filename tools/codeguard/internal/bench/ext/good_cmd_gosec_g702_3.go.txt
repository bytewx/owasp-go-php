package main

import (
	"net/http"
	"os/exec"
)

func contextOnly(r *http.Request) {
	// Safe - ctx carries no argv; command and args are constants
	exec.CommandContext(r.Context(), "git", "rev-parse", "--show-toplevel").Run()
}
