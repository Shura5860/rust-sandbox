// Package rsb provides a lightweight Go wrapper around the `rsb ai-exec` CLI.
package rsb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
)

// IsolationInfo holds the nested `"isolation"` object emitted by `rsb ai-exec`.
type IsolationInfo struct {
	Namespaces      bool    `json:"namespaces"`
	LandlockABI     *int    `json:"landlock_abi"`
	SeccompBPFInsns int     `json:"seccomp_bpf_insns"`
	CgroupV2        bool    `json:"cgroup_v2"`
	MemoryPeakBytes *uint64 `json:"memory_peak_bytes,omitempty"`
}

// Report holds the JSON output produced by `rsb ai-exec`.
type Report struct {
	Ok        bool           `json:"ok"`
	ExitCode  *int           `json:"exit_code"`
	Signal    *int           `json:"signal"`
	TimedOut  bool           `json:"timed_out"`
	SetupMs   float64        `json:"setup_ms"`
	TotalMs   float64        `json:"total_ms"`
	Stdout    string         `json:"stdout"`
	Stderr    string         `json:"stderr"`
	Error     string         `json:"error,omitempty"`
	Isolation *IsolationInfo `json:"isolation,omitempty"`
}

// Options configures a single `rsb ai-exec` invocation.
type Options struct {
	RsbBin       string
	Preset       string
	Profile      string
	TimeoutMs    uint64
	MemMb        uint64
	AllowDomains []string
	RO           []string
	RW           []string
	NoNs         bool
}

// Exec executes program with args inside `rsb ai-exec`.
func Exec(ctx context.Context, program string, args []string, opts Options) (*Report, error) {
	bin := opts.RsbBin
	if bin == "" {
		bin = "rsb"
	}
	var cli []string
	cli = append(cli, "ai-exec")
	if opts.Preset != "" {
		cli = append(cli, "--preset", opts.Preset)
	}
	if opts.Profile != "" {
		cli = append(cli, "--profile", opts.Profile)
	}
	if opts.TimeoutMs > 0 {
		cli = append(cli, "--timeout-ms", fmt.Sprintf("%d", opts.TimeoutMs))
	}
	if opts.MemMb > 0 {
		cli = append(cli, "--mem-mb", fmt.Sprintf("%d", opts.MemMb))
	}
	if opts.NoNs {
		cli = append(cli, "--no-ns")
	}
	for _, d := range opts.AllowDomains {
		cli = append(cli, "--allow-domain", d)
	}
	for _, p := range opts.RO {
		cli = append(cli, "--ro", p)
	}
	for _, p := range opts.RW {
		cli = append(cli, "--rw", p)
	}
	cli = append(cli, "--", program)
	cli = append(cli, args...)

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, cli...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	out := bytes.TrimSpace(stdout.Bytes())
	if len(out) > 0 && out[0] == '{' {
		var rep Report
		if err := json.Unmarshal(out, &rep); err != nil {
			return nil, fmt.Errorf("decode rsb report: %w", err)
		}
		return &rep, nil
	}
	if runErr != nil {
		return nil, fmt.Errorf("rsb ai-exec failed: %w (%s)", runErr, stderr.String())
	}
	return nil, fmt.Errorf("unexpected empty output from rsb ai-exec")
}
