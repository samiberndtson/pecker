// SPDX-FileCopyrightText: 2026 Sami Berndtson
// SPDX-License-Identifier: GPL-3.0-or-later


package main

import (
	"flag"
	"fmt"
	"time"
	"os"
	"os/signal"
	"context"
	"syscall"
)


func main() {
	portsFlag := flag.String("ports", "", "Ports to scan (e.g. 80,443,1000-2000). Defaults to 1-65535.")
	timeoutFlag := flag.Duration("timeout", 2*time.Second, "Connection and DNS timeout")
	workersFlag := flag.Int("workers", 1000, "Number of concurrent scan workers")
	jsonFlag := flag.Bool("json", false, "Output results and errors as NDJSON")
	closedFlag := flag.Bool("closed", false, "Include closed/filtered ports in output")
	skipUnreachableFlag := flag.Bool("skip-unreachable", true, "Abort remaining ports for a host on ICMP unreachable errors")
	flag.Parse()

	targets := flag.Args()
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: portscanner [flags] <ip|cidr|domain>...")
		flag.PrintDefaults()
		os.Exit(1)
	}

	ports, err := parsePorts(*portsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	s := &Scanner{
		Timeout:         *timeoutFlag,
		JSONOutput:      *jsonFlag,
		PrintClosed:     *closedFlag,
		SkipUnreachable: *skipUnreachableFlag,
		ErrorOut:        os.Stderr,
		ResultOut:       os.Stdout,
		Workers:         *workersFlag,
		Ports:           ports,
	}

	s.Run(ctx)
	for _, t := range targets {
		s.AddTarget(t)
	}
	s.Done()
	
	os.Exit(0)
}
