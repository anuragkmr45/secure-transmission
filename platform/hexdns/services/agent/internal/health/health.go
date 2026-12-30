package health

import (
	"os"
	"runtime"
	"time"
)

type Result struct {
	Status    string `json:"status"`
	Service   string `json:"service"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Timestamp string `json:"timestamp"`
}

func Local() Result {
	hostname, _ := os.Hostname()
	return Result{
		Status:    "ok",
		Service:   "hexdns-agent",
		Hostname:  hostname,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
}
