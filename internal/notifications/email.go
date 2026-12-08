package notifications

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// EmailSender delivers transactional security emails (password resets, verification links, invites)
// out-of-band without exposing plaintext tokens into the Kafka outbox log.
type EmailSender interface {
	SendPasswordReset(ctx context.Context, toEmail, rawToken string, expiresAt time.Time) error
	SendEmailVerification(ctx context.Context, toEmail, rawToken string, expiresAt time.Time) error
	SendInvite(ctx context.Context, toEmail, rawToken string, expiresAt time.Time) error
}

// LogEmailSender logs sanitized email dispatch events for local development when SMTP is disabled.
type LogEmailSender struct {
	logger  *slog.Logger
	baseURL string
}

func NewLogEmailSender(logger *slog.Logger, baseURL string) *LogEmailSender {
	if baseURL == "" {
		baseURL = "https://identity.internal"
	}
	return &LogEmailSender{logger: logger, baseURL: strings.TrimRight(baseURL, "/")}
}

func (l *LogEmailSender) SendPasswordReset(_ context.Context, toEmail, _ string, expiresAt time.Time) error {
	if l.logger != nil {
		l.logger.Info("transactional_email_dispatched", "template", "password_reset", "to", toEmail, "expires_at", expiresAt)
	}
	return nil
}

func (l *LogEmailSender) SendEmailVerification(_ context.Context, toEmail, _ string, expiresAt time.Time) error {
	if l.logger != nil {
		l.logger.Info("transactional_email_dispatched", "template", "email_verification", "to", toEmail, "expires_at", expiresAt)
	}
	return nil
}

func (l *LogEmailSender) SendInvite(_ context.Context, toEmail, _ string, expiresAt time.Time) error {
	if l.logger != nil {
		l.logger.Info("transactional_email_dispatched", "template", "registration_invite", "to", toEmail, "expires_at", expiresAt)
	}
	return nil
}

// SMTPEmailSender sends transactional IAM emails over TLS/STARTTLS SMTP.
type SMTPEmailSender struct {
	addr     string
	host     string
	from     string
	username string
	password string
	baseURL  string
}

func NewSMTPEmailSender(host string, port int, from, username, password, baseURL string) *SMTPEmailSender {
	if baseURL == "" {
		baseURL = "https://identity.internal"
	}
	return &SMTPEmailSender{
		addr:     fmt.Sprintf("%s:%d", host, port),
		host:     host,
		from:     from,
		username: username,
		password: password,
		baseURL:  strings.TrimRight(baseURL, "/"),
	}
}

func (s *SMTPEmailSender) SendPasswordReset(ctx context.Context, toEmail, rawToken string, expiresAt time.Time) error {
	link := fmt.Sprintf("%s/reset-password?token=%s", s.baseURL, url.QueryEscape(rawToken))
	body := fmt.Sprintf("Use this single-use link to reset your password (expires %s):\n\n%s\n", expiresAt.Format(time.RFC3339), link)
	return s.send(ctx, toEmail, "Password Reset Request", body)
}

func (s *SMTPEmailSender) SendEmailVerification(ctx context.Context, toEmail, rawToken string, expiresAt time.Time) error {
	link := fmt.Sprintf("%s/verify-email?token=%s", s.baseURL, url.QueryEscape(rawToken))
	body := fmt.Sprintf("Verify your email address (expires %s):\n\n%s\n", expiresAt.Format(time.RFC3339), link)
	return s.send(ctx, toEmail, "Verify Your Email Address", body)
}

func (s *SMTPEmailSender) SendInvite(ctx context.Context, toEmail, rawToken string, expiresAt time.Time) error {
	link := fmt.Sprintf("%s/register?invite=%s", s.baseURL, url.QueryEscape(rawToken))
	body := fmt.Sprintf("You have been invited to register (expires %s):\n\n%s\n", expiresAt.Format(time.RFC3339), link)
	return s.send(ctx, toEmail, "Organization Account Invitation", body)
}

func (s *SMTPEmailSender) send(_ context.Context, toEmail, subject, body string) error {
	msg := strings.Join([]string{
		"From: " + s.from,
		"To: " + toEmail,
		"Subject: " + subject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")

	c, err := smtp.Dial(s.addr)
	if err != nil {
		return err
	}
	defer c.Close()

	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if s.username != "" {
		auth := smtp.PlainAuth("", s.username, s.password, s.host)
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(s.from); err != nil {
		return err
	}
	if err := c.Rcpt(toEmail); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}
