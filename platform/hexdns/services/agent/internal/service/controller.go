package service

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ServicePowerDNS = "powerdns-auth"
	ServiceUnbound  = "unbound"
	ServiceDNSDist  = "dnsdist"

	ActionValidate = "validate"
	ActionReload   = "reload"
	ActionRestart  = "restart"
	ActionStatus   = "status"
	ActionProbe    = "probe"
)

type Controller interface {
	Validate(ctx context.Context, service string) Result
	Reload(ctx context.Context, service string) Result
	Restart(ctx context.Context, service string) Result
	Status(ctx context.Context, service string) Result
	Probe(ctx context.Context, service string) Result
	Plan(roles []string) Plan
	DryRunPlan(roles []string) Plan
}

type Result struct {
	Service    string `json:"service"`
	Action     string `json:"action"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	StartedAt  string `json:"startedAt,omitempty"`
	FinishedAt string `json:"finishedAt,omitempty"`
}

type Plan struct {
	Controller string   `json:"controller"`
	Services   []string `json:"services"`
	DryRun     bool     `json:"dryRun"`
	Message    string   `json:"message,omitempty"`
}

type CommandSet struct {
	Validate map[string]string
	Reload   map[string]string
	Restart  map[string]string
	Status   map[string]string
}

type Options struct {
	Mode           string
	Timeout        time.Duration
	Commands       CommandSet
	AllowRestart   bool
	ContainerMode  bool
	SystemdEnabled bool
}

func NewController(options Options) Controller {
	if options.Timeout <= 0 {
		options.Timeout = 15 * time.Second
	}
	switch strings.ToLower(strings.TrimSpace(options.Mode)) {
	case "command":
		return CommandController{options: options}
	case "systemd":
		return SystemdController{timeout: options.Timeout, enabled: options.SystemdEnabled, systemctlPath: "systemctl"}
	case "container":
		options.ContainerMode = true
		return CommandController{options: options}
	default:
		return NoopController{}
	}
}

type NoopController struct{}

func (NoopController) Validate(ctx context.Context, serviceName string) Result {
	return skipped(serviceName, ActionValidate, "noop controller does not run external validators")
}

func (NoopController) Reload(ctx context.Context, serviceName string) Result {
	return skipped(serviceName, ActionReload, "service reload disabled")
}

func (NoopController) Restart(ctx context.Context, serviceName string) Result {
	return skipped(serviceName, ActionRestart, "service restart disabled")
}

func (NoopController) Status(ctx context.Context, serviceName string) Result {
	return skipped(serviceName, ActionStatus, "noop controller does not query service status")
}

func (NoopController) Probe(ctx context.Context, serviceName string) Result {
	return skipped(serviceName, ActionProbe, "noop controller does not run service probes")
}

func (NoopController) Plan(roles []string) Plan {
	return Plan{Controller: "noop", Services: ServicesForRoles(roles), DryRun: true, Message: "no-op controller; no services will be mutated"}
}

func (NoopController) DryRunPlan(roles []string) Plan {
	return NoopController{}.Plan(roles)
}

type CommandController struct {
	options Options
}

func (c CommandController) Validate(ctx context.Context, serviceName string) Result {
	return c.run(ctx, serviceName, ActionValidate, c.options.Commands.Validate)
}

func (c CommandController) Reload(ctx context.Context, serviceName string) Result {
	return c.run(ctx, serviceName, ActionReload, c.options.Commands.Reload)
}

func (c CommandController) Restart(ctx context.Context, serviceName string) Result {
	if !c.options.AllowRestart {
		return skipped(serviceName, ActionRestart, "service restart disabled")
	}
	return c.run(ctx, serviceName, ActionRestart, c.options.Commands.Restart)
}

func (c CommandController) Status(ctx context.Context, serviceName string) Result {
	return commandServiceStatusResult(c.run(ctx, serviceName, ActionStatus, c.options.Commands.Status))
}

func (c CommandController) Probe(ctx context.Context, serviceName string) Result {
	return skipped(serviceName, ActionProbe, "command controller does not provide implicit probes")
}

func (c CommandController) Plan(roles []string) Plan {
	mode := "command"
	if c.options.ContainerMode {
		mode = "container"
	}
	return Plan{Controller: mode, Services: ServicesForRoles(roles), DryRun: false}
}

func (c CommandController) DryRunPlan(roles []string) Plan {
	plan := c.Plan(roles)
	plan.DryRun = true
	plan.Message = "dry-run service action plan"
	return plan
}

func (c CommandController) run(ctx context.Context, serviceName string, action string, commands map[string]string) Result {
	start := time.Now().UTC()
	serviceName, err := NormalizeService(serviceName)
	if err != nil {
		return failed(serviceName, action, start, err.Error(), "", "")
	}
	raw := strings.TrimSpace(commands[serviceName])
	if raw == "" {
		return skipped(serviceName, action, "no command configured")
	}
	if !utf8.ValidString(raw) || strings.ContainsRune(raw, utf8.RuneError) || strings.ContainsFunc(raw, unicode.IsControl) {
		return failed(serviceName, action, start, "unsafe command text", "", "")
	}
	argv := splitCommand(raw)
	if len(argv) == 0 {
		return failed(serviceName, action, start, "empty command", "", "")
	}
	if strings.Contains(argv[0], "|") || strings.Contains(argv[0], ";") || strings.Contains(argv[0], "&") {
		return failed(serviceName, action, start, "unsafe command executable", "", "")
	}
	runCtx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	out := RedactOutput(stdout.String())
	errOut := RedactOutput(stderr.String())
	if runCtx.Err() == context.DeadlineExceeded {
		return failed(serviceName, action, start, "command timed out", out, errOut)
	}
	if err != nil {
		return failed(serviceName, action, start, err.Error(), out, errOut)
	}
	return Result{
		Service:    serviceName,
		Action:     action,
		Status:     "succeeded",
		Message:    "command completed",
		Stdout:     out,
		Stderr:     errOut,
		StartedAt:  start.Format(time.RFC3339Nano),
		FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

type SystemdController struct {
	timeout       time.Duration
	enabled       bool
	systemctlPath string
}

func (c SystemdController) Validate(ctx context.Context, serviceName string) Result {
	serviceName, err := NormalizeService(serviceName)
	if err != nil {
		return failed(serviceName, ActionValidate, time.Now().UTC(), err.Error(), "", "")
	}
	if !c.enabled {
		return skipped(serviceName, ActionValidate, "systemd controller selected but disabled by policy")
	}
	result := c.runSystemctl(ctx, serviceName, ActionValidate, "show", "--property=LoadState", "--value", serviceName)
	return systemdUnitValidationResult(result)
}

func (c SystemdController) Reload(ctx context.Context, serviceName string) Result {
	serviceName, err := NormalizeService(serviceName)
	if err != nil {
		return failed(serviceName, ActionReload, time.Now().UTC(), err.Error(), "", "")
	}
	if !c.enabled {
		return skipped(serviceName, ActionReload, "systemd controller selected but disabled by policy")
	}
	return c.runSystemctl(ctx, serviceName, ActionReload, "reload", serviceName)
}

func (c SystemdController) Restart(ctx context.Context, serviceName string) Result {
	serviceName, err := NormalizeService(serviceName)
	if err != nil {
		return failed(serviceName, ActionRestart, time.Now().UTC(), err.Error(), "", "")
	}
	return skipped(serviceName, ActionRestart, "systemd restart is disabled by default")
}

func (c SystemdController) Status(ctx context.Context, serviceName string) Result {
	serviceName, err := NormalizeService(serviceName)
	if err != nil {
		return failed(serviceName, ActionStatus, time.Now().UTC(), err.Error(), "", "")
	}
	if !c.enabled {
		return skipped(serviceName, ActionStatus, "systemd controller selected but disabled by policy")
	}
	result := c.runSystemctl(ctx, serviceName, ActionStatus, "is-active", serviceName)
	return systemdServiceStatusResult(result)
}

func (c SystemdController) Probe(ctx context.Context, serviceName string) Result {
	return skipped(serviceName, ActionProbe, "systemd controller does not provide implicit probes")
}

func (c SystemdController) Plan(roles []string) Plan {
	return Plan{Controller: "systemd", Services: ServicesForRoles(roles), DryRun: !c.enabled, Message: "systemd controller validates service names before actions"}
}

func (c SystemdController) DryRunPlan(roles []string) Plan {
	plan := c.Plan(roles)
	plan.DryRun = true
	return plan
}

func (c SystemdController) runSystemctl(ctx context.Context, serviceName string, action string, args ...string) Result {
	executable := c.systemctlPath
	if executable == "" {
		executable = "systemctl"
	}
	return runFixedCommand(ctx, c.timeout, serviceName, action, executable, args...)
}

func runFixedCommand(ctx context.Context, timeout time.Duration, serviceName string, action string, executable string, args ...string) Result {
	start := time.Now().UTC()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if strings.TrimSpace(executable) == "" || executable != strings.TrimSpace(executable) || strings.ContainsFunc(executable, unicode.IsControl) {
		return failed(serviceName, action, start, "unsafe command executable", "", "")
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, executable, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := RedactOutput(stdout.String())
	errOut := RedactOutput(stderr.String())
	if runCtx.Err() == context.DeadlineExceeded {
		return failed(serviceName, action, start, "command timed out", out, errOut)
	}
	if err != nil {
		return failed(serviceName, action, start, err.Error(), out, errOut)
	}
	return Result{
		Service:    serviceName,
		Action:     action,
		Status:     "succeeded",
		Message:    "fixed command completed",
		Stdout:     out,
		Stderr:     errOut,
		StartedAt:  start.Format(time.RFC3339Nano),
		FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func systemdUnitValidationResult(result Result) Result {
	if result.Status != "succeeded" {
		return result
	}
	if strings.EqualFold(strings.TrimSpace(result.Stdout), "loaded") {
		result.Message = "systemd unit is loaded"
		result.Stdout = ""
		return result
	}
	result.Status = "failed"
	result.Message = "systemd unit is not loaded"
	result.Stdout = ""
	return result
}

func systemdServiceStatusResult(result Result) Result {
	if result.Status != "succeeded" {
		return result
	}
	if strings.EqualFold(strings.TrimSpace(result.Stdout), "active") {
		result.Message = "systemd service is active"
		result.Stdout = ""
		return result
	}
	result.Status = "failed"
	result.Message = "systemd service is not active"
	result.Stdout = ""
	result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result
}

func commandServiceStatusResult(result Result) Result {
	if result.Status != "succeeded" {
		return result
	}
	if strings.EqualFold(strings.TrimSpace(result.Stdout), "active") {
		result.Message = "command service is active"
		result.Stdout = ""
		return result
	}
	result.Status = "failed"
	result.Message = "command service is not active"
	result.Stdout = ""
	result.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return result
}

func ServicesForRoles(roles []string) []string {
	out := map[string]struct{}{}
	for _, role := range roles {
		switch strings.TrimSpace(role) {
		case "auth-primary", "auth-secondary":
			out[ServicePowerDNS] = struct{}{}
		case "resolver":
			out[ServiceUnbound] = struct{}{}
		case "edge":
			out[ServiceDNSDist] = struct{}{}
		}
	}
	services := make([]string, 0, len(out))
	for serviceName := range out {
		services = append(services, serviceName)
	}
	sort.Strings(services)
	return services
}

func NormalizeService(serviceName string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(serviceName)) {
	case "powerdns", "pdns", "pdns-auth", "powerdns-auth":
		return ServicePowerDNS, nil
	case "unbound":
		return ServiceUnbound, nil
	case "dnsdist":
		return ServiceDNSDist, nil
	default:
		return "", fmt.Errorf("unknown service %q", serviceName)
	}
}

func RedactOutput(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	lower := strings.ToLower(value)
	for _, marker := range []string{"password", "token", "credential", "private key", "api_key", "api-key", "secret", "bearer ", "hexdns_node_", "hexdns_enroll_", "lab-api-key"} {
		if strings.Contains(lower, marker) {
			return "[REDACTED]"
		}
	}
	return value
}

func splitCommand(value string) []string {
	return strings.Fields(value)
}

func skipped(serviceName string, action string, message string) Result {
	normalized, err := NormalizeService(serviceName)
	if err != nil {
		return failed(serviceName, action, time.Now().UTC(), err.Error(), "", "")
	}
	return Result{
		Service:    normalized,
		Action:     action,
		Status:     "skipped",
		Message:    message,
		StartedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func failed(serviceName string, action string, start time.Time, message string, stdout string, stderr string) Result {
	return Result{
		Service:    serviceName,
		Action:     action,
		Status:     "failed",
		Message:    message,
		Stdout:     stdout,
		Stderr:     stderr,
		StartedAt:  start.Format(time.RFC3339Nano),
		FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
}
