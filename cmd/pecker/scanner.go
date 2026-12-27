// SPDX-FileCopyrightText: 2026 Sami Berndtson
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type ScanResult struct {
	IP     netip.Addr `json:"ip"`
	PTR    string     `json:"ptr,omitempty"`
	Port   uint16     `json:"port"`
	Status string     `json:"status"`
}

type resolvedHost struct {
	IP   netip.Addr
	PTR  string
	dead *atomic.Bool
}

type scanJob struct {
	Host resolvedHost
	Port uint16
}

type Scanner struct {
	Timeout         time.Duration
	JSONOutput      bool
	PrintClosed     bool
	SkipUnreachable bool
	ErrorOut        io.Writer
	ResultOut       io.Writer
	Workers         int
	Ports           []uint16

	targetsCh chan string
	jobsCh    chan scanJob
	resultsCh chan ScanResult
	errorsCh  chan error

	resolveWg sync.WaitGroup
	workerWg  sync.WaitGroup
	outputWg  sync.WaitGroup
	errorWg   sync.WaitGroup
	closeOnce sync.Once
}

func (s *Scanner) Run(ctx context.Context) {
	if s.Workers <= 0 {
		s.Workers = 100
	}
	if s.Timeout <= 0 {
		s.Timeout = 2 * time.Second
	}
	if s.ErrorOut == nil {
		s.ErrorOut = os.Stderr
	}
	if s.ResultOut == nil {
		s.ResultOut = os.Stdout
	}

	s.targetsCh = make(chan string, 128)
	s.jobsCh = make(chan scanJob, s.Workers*2)
	s.resultsCh = make(chan ScanResult, s.Workers)
	s.errorsCh = make(chan error, 128)

	// 1. Start dedicated result and error printers
	s.outputWg.Add(1)
	go s.printResults()

	s.errorWg.Add(1)
	go s.printErrors()

	// 2. Start port-scanning worker pool
	for i := 0; i < s.Workers; i++ {
		s.workerWg.Add(1)
		go s.scanWorker(ctx)
	}

	// 3. Start target resolvers
	resolverCount := 32
	for i := 0; i < resolverCount; i++ {
		s.resolveWg.Add(1)
		go s.resolveWorker(ctx)
	}

	// Stage 1 done -> close jobsCh
	go func() {
		s.resolveWg.Wait()
		close(s.jobsCh)
	}()

	// Stage 2 done -> close resultsCh and errorsCh
	go func() {
		s.workerWg.Wait()
		close(s.resultsCh)
		close(s.errorsCh)
	}()
}


func (s *Scanner) AddTarget(target string) {
	s.targetsCh <- strings.TrimSpace(target)
}

func (s *Scanner) Done() {
	s.closeOnce.Do(func() {
		close(s.targetsCh)
	})
	s.outputWg.Wait()
	s.errorWg.Wait()
}

func (s *Scanner) resolveWorker(ctx context.Context) {
	defer s.resolveWg.Done()
	resolver := &net.Resolver{}

	for target := range s.targetsCh {
		if ctx.Err() != nil {
			return
		}
		if target == "" {
			continue
		}

		// Case 1: Single IP Address
		if addr, err := netip.ParseAddr(target); err == nil {
			s.dispatchHost(ctx, resolver, addr)
			continue
		}

		// Case 2: CIDR Range
		if prefix, err := netip.ParsePrefix(target); err == nil {
			prefix = prefix.Masked()
			for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
				if ctx.Err() != nil {
					return
				}
				s.dispatchHost(ctx, resolver, addr)
			}
			continue
		}

		// Case 3: Domain / Hostname
		lookupCtx, cancel := context.WithTimeout(ctx, s.Timeout)
		ips, err := resolver.LookupNetIP(lookupCtx, "ip", target)
		cancel()
		if err != nil {
			s.emitError(ctx, fmt.Errorf("could not resolve %s", target))
			continue
		}

		for _, addr := range ips {
			if ctx.Err() != nil {
				return
			}
			s.dispatchHost(ctx, resolver, addr)
		}
	}
}


func (s *Scanner) dispatchHost(ctx context.Context, resolver *net.Resolver, addr netip.Addr) {
	ptr := ""
	lookupCtx, cancel := context.WithTimeout(ctx, s.Timeout)
	names, err := resolver.LookupAddr(lookupCtx, addr.String())
	cancel()
	if err == nil && len(names) > 0 {
		ptr = strings.TrimSuffix(names[0], ".")
	}

	host := resolvedHost{
		IP:   addr,
		PTR:  ptr,
		dead: &atomic.Bool{},
	}

	if len(s.Ports) == 0 {
		for p := 1; p <= 65535; p++ {
			if !s.enqueuePort(ctx, host, uint16(p)) {
				return
			}
		}
		return
	}

	for _, port := range s.Ports {
		if !s.enqueuePort(ctx, host, port) {
			return
		}
	}
}

func (s *Scanner) enqueuePort(ctx context.Context, host resolvedHost, port uint16) bool {
	if s.SkipUnreachable && host.dead.Load() {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case s.jobsCh <- scanJob{Host: host, Port: port}:
		return true
	}
}

func (s *Scanner) scanWorker(ctx context.Context) {
	defer s.workerWg.Done()
	dialer := &net.Dialer{Timeout: s.Timeout}

	for job := range s.jobsCh {
		if ctx.Err() != nil {
			return
		}
		if s.SkipUnreachable && job.Host.dead.Load() {
			continue
		}

		targetAddr := netip.AddrPortFrom(job.Host.IP, job.Port).String()
		conn, err := dialer.DialContext(ctx, "tcp", targetAddr)

		status := "Closed"
		if err == nil {
			status = "Open"
			conn.Close()
		} else {
			if s.SkipUnreachable && isHostUnreachable(err) {
				if job.Host.dead.CompareAndSwap(false, true) {
					s.emitError(ctx, fmt.Errorf("%s unreachable (%v), skipping remaining ports", job.Host.IP, err))
				}
				continue
			}
			if !s.PrintClosed {
				continue
			}
		}

		select {
		case <-ctx.Done():
			return
		case s.resultsCh <- ScanResult{
			IP:     job.Host.IP,
			PTR:    job.Host.PTR,
			Port:   job.Port,
			Status: status,
		}:
		}
	}
}


func (s *Scanner) emitError(ctx context.Context, err error) {
	select {
	case <-ctx.Done():
	case s.errorsCh <- err:
	}
}

func (s *Scanner) printResults() {
	defer s.outputWg.Done()
	enc := json.NewEncoder(s.ResultOut)

	for res := range s.resultsCh {
		if s.JSONOutput {
			_ = enc.Encode(res)
			continue
		}

		if res.PTR != "" {
			fmt.Fprintf(s.ResultOut, "%s (%s) Port %d %s\n", res.IP, res.PTR, res.Port, res.Status)
		} else {
			fmt.Fprintf(s.ResultOut, "%s Port %d %s\n", res.IP, res.Port, res.Status)
		}
	}
}

func (s *Scanner) printErrors() {
	defer s.errorWg.Done()
	enc := json.NewEncoder(s.ErrorOut)

	for err := range s.errorsCh {
		if s.JSONOutput {
			_ = enc.Encode(map[string]string{"error": err.Error()})
			continue
		}
		fmt.Fprintf(s.ErrorOut, "error: %v\n", err)
	}
}

func isHostUnreachable(err error) bool {
	return errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTDOWN)
}

func parsePorts(spec string) ([]uint16, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}

	seen := make(map[uint16]struct{})
	var ports []uint16

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if startStr, endStr, isRange := strings.Cut(part, "-"); isRange {
			start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
			end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range: %q", part)
			}
			for p := start; p <= end; p++ {
				u := uint16(p)
				if _, ok := seen[u]; !ok {
					seen[u] = struct{}{}
					ports = append(ports, u)
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port: %q", part)
			}
			u := uint16(p)
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				ports = append(ports, u)
			}
		}
	}

	return ports, nil
}
