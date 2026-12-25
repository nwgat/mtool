package main

import (
	"fmt"
	"os"
	"os/exec"
)

const daemonEnvKey = "MTOOL_DAEMON"

// isDaemonChild reports whether this process was re-executed as a background daemon.
func isDaemonChild() bool {
	return os.Getenv(daemonEnvKey) == "1"
}

// startDaemon re-executes the current binary detached from the terminal,
// redirecting stdout/stderr to logPath (appended).
func startDaemon(logPath string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("resolve executable: %w", err)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return 0, fmt.Errorf("open log file %s: %w", logPath, err)
	}
	defer logFile.Close()

	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), daemonEnvKey+"=1")
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = daemonSysProcAttr()

	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start background process: %w", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}
