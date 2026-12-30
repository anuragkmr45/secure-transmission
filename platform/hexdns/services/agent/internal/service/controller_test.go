package service

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNoopReloadSkipped(t *testing.T) {
	result := NoopController{}.Reload(context.Background(), ServiceUnbound)
	if result.Status != "skipped" {
		t.Fatalf("expected skipped reload, got %#v", result)
	}
}

func TestUnknownServiceRejected(t *testing.T) {
	result := NoopController{}.Reload(context.Background(), "unknown")
	if result.Status != "failed" {
		t.Fatalf("expected failed unknown service, got %#v", result)
	}
}

func TestCommandReloadSuccess(t *testing.T) {
	controller := CommandController{options: Options{
		Timeout: time.Second,
		Commands: CommandSet{Reload: map[string]string{
			ServiceUnbound: "echo ok",
		}},
	}}
	result := controller.Reload(context.Background(), ServiceUnbound)
	if result.Status != "succeeded" || strings.TrimSpace(result.Stdout) != "ok" {
		t.Fatalf("unexpected reload result: %#v", result)
	}
}

func TestCommandReloadFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	controller := CommandController{options: Options{
		Timeout: time.Second,
		Commands: CommandSet{Reload: map[string]string{
			ServiceUnbound: "sh -c false",
		}},
	}}
	result := controller.Reload(context.Background(), ServiceUnbound)
	if result.Status != "failed" {
		t.Fatalf("expected failed reload, got %#v", result)
	}
}

func TestCommandRejectsControlCharacterText(t *testing.T) {
	controller := CommandController{options: Options{
		Timeout: time.Second,
		Commands: CommandSet{Reload: map[string]string{
			ServiceUnbound: "echo ok\nprintf ambiguous",
		}},
	}}
	result := controller.Reload(context.Background(), ServiceUnbound)
	if result.Status != "failed" || result.Message != "unsafe command text" || result.Stdout != "" || result.Stderr != "" {
		t.Fatalf("control-character command result = %#v, want fail before execution", result)
	}
}

func TestCommandRejectsFormFeedCommandText(t *testing.T) {
	controller := CommandController{options: Options{
		Timeout: time.Second,
		Commands: CommandSet{Reload: map[string]string{
			ServiceUnbound: "printf should-not-run\fambiguous",
		}},
	}}
	result := controller.Reload(context.Background(), ServiceUnbound)
	if result.Status != "failed" || result.Message != "unsafe command text" || result.Stdout != "" || result.Stderr != "" {
		t.Fatalf("form-feed command result = %#v, want fail before execution", result)
	}
}

func TestCommandTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sleep")
	}
	controller := CommandController{options: Options{
		Timeout: 10 * time.Millisecond,
		Commands: CommandSet{Reload: map[string]string{
			ServiceUnbound: "sleep 1",
		}},
	}}
	result := controller.Reload(context.Background(), ServiceUnbound)
	if result.Status != "failed" || !strings.Contains(result.Message, "timed out") {
		t.Fatalf("expected timeout failure, got %#v", result)
	}
}

func TestCommandOutputRedacted(t *testing.T) {
	controller := CommandController{options: Options{
		Timeout: time.Second,
		Commands: CommandSet{Reload: map[string]string{
			ServiceUnbound: "echo bearer secret-token",
		}},
	}}
	result := controller.Reload(context.Background(), ServiceUnbound)
	if result.Stdout != "[REDACTED]" {
		t.Fatalf("expected redacted stdout, got %#v", result)
	}
}

func TestCommandStatusAcceptsActiveOutput(t *testing.T) {
	controller := CommandController{options: Options{
		Timeout: time.Second,
		Commands: CommandSet{Status: map[string]string{
			ServiceUnbound: "printf active",
		}},
	}}
	result := controller.Status(context.Background(), ServiceUnbound)
	if result.Status != "succeeded" || result.Message != "command service is active" || result.Stdout != "" {
		t.Fatalf("active command service status = %#v", result)
	}
}

func TestCommandStatusRejectsNonActiveOutput(t *testing.T) {
	controller := CommandController{options: Options{
		Timeout: time.Second,
		Commands: CommandSet{Status: map[string]string{
			ServiceUnbound: "printf inactive",
		}},
	}}
	result := controller.Status(context.Background(), ServiceUnbound)
	if result.Status != "failed" || result.Message != "command service is not active" || result.Stdout != "" {
		t.Fatalf("inactive command service status = %#v", result)
	}
}

func TestServicesForRoles(t *testing.T) {
	services := ServicesForRoles([]string{"edge", "resolver", "auth-primary"})
	got := strings.Join(services, ",")
	want := "dnsdist,powerdns-auth,unbound"
	if got != want {
		t.Fatalf("services = %q, want %q", got, want)
	}
}

func TestSystemdUnitValidationAcceptsLoadedUnit(t *testing.T) {
	result := systemdUnitValidationResult(Result{
		Service: ServiceUnbound,
		Action:  ActionValidate,
		Status:  "succeeded",
		Stdout:  "loaded\n",
	})
	if result.Status != "succeeded" || result.Message != "systemd unit is loaded" || result.Stdout != "" {
		t.Fatalf("loaded unit validation = %#v", result)
	}
}

func TestSystemdUnitValidationRejectsUnloadedUnit(t *testing.T) {
	result := systemdUnitValidationResult(Result{
		Service: ServiceUnbound,
		Action:  ActionValidate,
		Status:  "succeeded",
		Stdout:  "not-found\n",
	})
	if result.Status != "failed" || result.Message != "systemd unit is not loaded" || result.Stdout != "" {
		t.Fatalf("unloaded unit validation = %#v", result)
	}
}

func TestSystemdStatusAcceptsActiveService(t *testing.T) {
	result := systemdServiceStatusResult(Result{
		Service: ServiceUnbound,
		Action:  ActionStatus,
		Status:  "succeeded",
		Stdout:  "active\n",
	})
	if result.Status != "succeeded" || result.Message != "systemd service is active" || result.Stdout != "" {
		t.Fatalf("active service status = %#v", result)
	}
}

func TestSystemdStatusRejectsNonActiveService(t *testing.T) {
	result := systemdServiceStatusResult(Result{
		Service: ServiceUnbound,
		Action:  ActionStatus,
		Status:  "succeeded",
		Stdout:  "inactive\n",
	})
	if result.Status != "failed" || result.Message != "systemd service is not active" || result.Stdout != "" {
		t.Fatalf("inactive service status = %#v", result)
	}
}

func TestSystemdValidationDisabledByDefault(t *testing.T) {
	result := (SystemdController{timeout: time.Second}).Validate(context.Background(), ServiceUnbound)
	if result.Status != "skipped" || result.Message != "systemd controller selected but disabled by policy" {
		t.Fatalf("disabled systemd validation = %#v", result)
	}
}

func TestSystemdControllerUsesFixedArgumentVectors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses shell script")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "systemctl.args")
	fakeSystemctl := filepath.Join(dir, "systemctl")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$SYSTEMD_ARG_LOG"
case "$1" in
  show) printf 'loaded\n' ;;
  is-active) printf 'active\n' ;;
  reload) exit 0 ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(fakeSystemctl, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake systemctl: %v", err)
	}
	t.Setenv("SYSTEMD_ARG_LOG", logPath)

	controller := SystemdController{timeout: time.Second, enabled: true, systemctlPath: fakeSystemctl}
	if result := controller.Validate(context.Background(), ServiceUnbound); result.Status != "succeeded" || result.Message != "systemd unit is loaded" {
		t.Fatalf("systemd validate = %#v", result)
	}
	if result := controller.Reload(context.Background(), ServiceUnbound); result.Status != "succeeded" {
		t.Fatalf("systemd reload = %#v", result)
	}
	if result := controller.Status(context.Background(), ServiceUnbound); result.Status != "succeeded" || result.Message != "systemd service is active" {
		t.Fatalf("systemd status = %#v", result)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read argv log: %v", err)
	}
	got := strings.TrimSpace(string(data))
	want := strings.Join([]string{
		"show --property=LoadState --value unbound",
		"reload unbound",
		"is-active unbound",
	}, "\n")
	if got != want {
		t.Fatalf("systemd argv log = %q, want %q", got, want)
	}
}
