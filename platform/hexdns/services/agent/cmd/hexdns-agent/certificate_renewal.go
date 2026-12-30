package main

import (
	"context"
	"log/slog"
	"time"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/mtls"
)

// certificateRenewalRunner supervises the opt-in Agent identity renewal check.
// A failed check or renewal is deliberately non-fatal: the current certificate
// remains in place and the next bounded interval retries the same operation.
type certificateRenewalRunner struct {
	interval time.Duration
	due      func() (bool, error)
	renew    func(context.Context) error
	logger   *slog.Logger
}

func (r certificateRenewalRunner) run(ctx context.Context) {
	if r.logger == nil {
		r.logger = slog.Default()
	}
	select {
	case <-ctx.Done():
		return
	default:
	}
	check := func() {
		due, err := r.due()
		if err != nil {
			r.logger.Warn("agent certificate renewal check failed", "reason", err)
			return
		}
		if !due {
			return
		}
		if err := r.renew(ctx); err != nil {
			r.logger.Error("agent certificate renewal failed; identity remains under the existing trust policy", "reason", err)
			return
		}
		r.logger.Info("agent certificate renewed")
	}

	check()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}

func startCertificateRenewalLoop(ctx context.Context, cfg config.Config, logger *slog.Logger) {
	if !cfg.CertificateRenewalEnabled {
		return
	}
	paths := certPathsForConfig(cfg)
	runner := certificateRenewalRunner{
		interval: time.Duration(cfg.CertificateRenewalIntervalSeconds) * time.Second,
		logger:   logger,
		due: func() (bool, error) {
			certPath, err := mtls.CertificatePath(paths)
			if err != nil {
				return false, err
			}
			return mtls.ExpiresWithin(certPath, time.Duration(cfg.CertificateRenewalWindowSeconds)*time.Second)
		},
		renew: func(renewCtx context.Context) error {
			_, err := renewAgentCertificate(renewCtx, cfg)
			return err
		},
	}
	go runner.run(ctx)
}
