package main

import (
	"flag"
	"os"

	"github.com/Wu-Wu/dms-password-bridge/internal/app"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false,
		"probe the local /healthz and exit (for container HEALTHCHECK)")
	flag.Parse()

	if *healthcheck {
		os.Exit(app.Healthcheck())
	}
	os.Exit(app.Run())
}
