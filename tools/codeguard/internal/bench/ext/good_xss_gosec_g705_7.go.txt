package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

type Masker struct{}

func (m *Masker) MaskSecrets(in string) string { return in }

func streamOutput(pipe io.Reader, outW io.Writer, wg *sync.WaitGroup) {
	defer wg.Done()
	masker := &Masker{}
	reader := bufio.NewReader(pipe)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimSuffix(line, "\r")
		if _, writeErr := fmt.Fprint(outW, masker.MaskSecrets(line)); writeErr != nil {
			break
		}
	}
}

func main() {
	cmd := exec.Command("echo", "hello world")
	stdoutPipe, _ := cmd.StdoutPipe()
	stderrPipe, _ := cmd.StderrPipe()
	_ = cmd.Start()
	var wg sync.WaitGroup
	wg.Add(2)
	go streamOutput(stdoutPipe, os.Stdout, &wg)
	go streamOutput(stderrPipe, os.Stderr, &wg)
	wg.Wait()
}
