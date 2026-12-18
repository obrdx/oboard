package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

var (
	acmeDomainPattern   = regexp.MustCompile(`(?i)Domain:\s*['"]([^'"]+)['"]`)
	acmeTXTValuePattern = regexp.MustCompile(`(?i)TXT\s+value:\s*['"]([^'"]+)['"]`)
	// acme.sh prints these only after the CA has issued a certificate in this run.
	acmeIssuedPattern = regexp.MustCompile(`(?i)\bCert success\b|\bYour cert is in\b`)
)

const certificateRenewalInterval = 12 * time.Hour

const (
	acmeNonceRetryLimit = 3
	// certificateNonceRetryCooldown stops a failed badNonce certificate from
	// opening a new order on every configuration prepare.
	certificateNonceRetryCooldown = 10 * time.Minute
)

var acmeNonceRetryDelay = time.Second

func (s *Server) startACMECertificateIssue(ctx context.Context, certificate *model.Certificate, renew, resumeManual bool) error {
	if certificate.ChallengeType == model.CertificateChallengeHTTP && (certificate.IssuanceServerID == nil || *certificate.IssuanceServerID <= 0) {
		return errors.New("HTTP-01 certificate has no issuance server")
	}
	if certificate.ACMECA == "google" && certificate.ChallengeType == model.CertificateChallengeHTTP {
		return errors.New("Google Trust Services 的 EAB 目前仅支持面板 DNS-01 或手动 DNS-01")
	}
	s.certificateIssueMu.Lock()
	if s.certificateIssues[certificate.ID] {
		s.certificateIssueMu.Unlock()
		return errors.New("certificate issuance is already running")
	}
	s.certificateIssues[certificate.ID] = true
	s.certificateIssueMu.Unlock()

	if certificate.Status == model.CertificateStatusIssuing && certificate.ChallengeType == model.CertificateChallengeHTTP {
		if active, _ := s.httpCertificateTaskState(ctx, *certificate); active {
			s.releaseCertificateIssue(certificate.ID)
			return errors.New("certificate issuance is already running")
		}
	}

	certificate.Status = model.CertificateStatusIssuing
	certificate.LastError = ""
	now := time.Now().UTC()
	certificate.LastRenewalAttemptAt = &now
	if err := s.store.UpdateCertificate(ctx, certificate); err != nil {
		s.releaseCertificateIssue(certificate.ID)
		return err
	}
	if certificate.ChallengeType == model.CertificateChallengeHTTP {
		payload := model.IssueCertificateHTTPTaskPayload{CertificateID: certificate.ID, Domains: certificate.Domains, AccountEmail: certificate.AccountEmail, ACMECA: certificate.ACMECA, Renew: renew}
		if _, err := s.queueAgentTask(ctx, *certificate.IssuanceServerID, model.AgentTaskTypeIssueCertificateHTTP, payload, time.Now().Unix()); err != nil {
			s.markCertificateIssueFailed(context.WithoutCancel(ctx), certificate, err)
			s.releaseCertificateIssue(certificate.ID)
			return err
		}
		s.releaseCertificateIssue(certificate.ID)
		return nil
	}
	issueCtx := context.WithoutCancel(ctx)
	go func(ctx context.Context) {
		defer s.releaseCertificateIssue(certificate.ID)
		if err := s.runDNSCertificateIssue(ctx, certificate, renew, resumeManual); err != nil {
			s.markCertificateIssueFailed(ctx, certificate, err)
		}
	}(issueCtx)
	return nil
}

func (s *Server) releaseCertificateIssue(id int64) {
	s.certificateIssueMu.Lock()
	delete(s.certificateIssues, id)
	s.certificateIssueMu.Unlock()
}

func (s *Server) isCertificateIssuingInMemory(id int64) bool {
	s.certificateIssueMu.Lock()
	running := s.certificateIssues[id]
	s.certificateIssueMu.Unlock()
	return running
}

func (s *Server) isCertificateActivelyIssuing(ctx context.Context, certificate model.Certificate) bool {
	if s.isCertificateIssuingInMemory(certificate.ID) {
		return true
	}
	if certificate.Status != model.CertificateStatusIssuing {
		return false
	}
	if certificate.ChallengeType == model.CertificateChallengeHTTP {
		active, _ := s.httpCertificateTaskState(ctx, certificate)
		return active
	}
	return false
}

func (s *Server) httpCertificateTaskState(ctx context.Context, certificate model.Certificate) (bool, string) {
	if certificate.IssuanceServerID == nil || *certificate.IssuanceServerID <= 0 {
		return false, "HTTP-01 签发服务器已删除，签发任务已中断"
	}
	if _, err := s.store.GetServer(ctx, *certificate.IssuanceServerID); err != nil {
		return false, "HTTP-01 签发服务器不可用，签发任务已中断"
	}
	tasks, err := s.store.ListTasksByServer(ctx, *certificate.IssuanceServerID, 100)
	if err != nil {
		return true, ""
	}
	for _, task := range tasks {
		if task.Type != model.AgentTaskTypeIssueCertificateHTTP {
			continue
		}
		var payload model.IssueCertificateHTTPTaskPayload
		if json.Unmarshal([]byte(task.PayloadJSON), &payload) != nil || payload.CertificateID != certificate.ID {
			continue
		}
		if task.Status == "pending" || task.Status == "running" {
			return true, ""
		}
		var result map[string]any
		if json.Unmarshal([]byte(task.ResultJSON), &result) == nil {
			if msg, ok := result["error"].(string); ok && strings.TrimSpace(msg) != "" {
				return false, strings.TrimSpace(msg)
			}
			if msg, ok := result["message"].(string); ok && strings.TrimSpace(msg) != "" {
				return false, strings.TrimSpace(msg)
			}
		}
		if task.Status == "succeeded" {
			return false, "HTTP-01 签发任务已完成但未回传证书材料"
		}
		return false, "HTTP-01 签发任务已结束"
	}
	return false, "未找到进行中的 HTTP-01 签发任务，签发已中断"
}

func (s *Server) recoverInterruptedCertificates(ctx context.Context) {
	certificates, err := s.store.ListCertificates(ctx)
	if err != nil {
		log.Printf("certificate recovery: list certificates: %v", err)
		return
	}
	for i := range certificates {
		cert := certificates[i]
		if cert.Status != model.CertificateStatusIssuing {
			continue
		}
		if s.isCertificateIssuingInMemory(cert.ID) {
			continue
		}
		reason := "主控重启，证书签发任务已中断"
		if cert.ChallengeType == model.CertificateChallengeHTTP {
			active, taskReason := s.httpCertificateTaskState(ctx, cert)
			if active {
				continue
			}
			reason = taskReason
		}
		s.certificateIssueMu.Lock()
		if s.certificateIssues[cert.ID] {
			s.certificateIssueMu.Unlock()
			continue
		}
		s.certificateIssues[cert.ID] = true
		s.certificateIssueMu.Unlock()

		fresh, err := s.store.GetCertificate(ctx, cert.ID)
		if err == nil && fresh != nil && fresh.Status == model.CertificateStatusIssuing {
			if s.storedCertificateUsable(fresh) {
				fresh.Status = model.CertificateStatusReady
			} else {
				fresh.Status = model.CertificateStatusFailed
			}
			fresh.LastError = trimACMEError(reason)
			if err := s.store.UpdateCertificate(ctx, fresh); err != nil {
				log.Printf("certificate %d: recover interrupted issuance: %v", fresh.ID, err)
			} else {
				s.signalConfigurationReconcile()
			}
		}
		s.releaseCertificateIssue(cert.ID)
	}
}

func (s *Server) markCertificateIssueFailed(ctx context.Context, certificate *model.Certificate, issueErr error) {
	usable := s.storedCertificateUsable(certificate)
	if strings.Contains(strings.ToLower(issueErr.Error()), "skipping. next renewal time is:") && usable {
		certificate.Status = model.CertificateStatusReady
		certificate.LastError = ""
		certificate.ValidationRecords = nil
		if err := s.store.UpdateCertificate(ctx, certificate); err != nil {
			log.Printf("certificate %d: persist skipped renewal: %v", certificate.ID, err)
		}
		s.signalConfigurationReconcile()
		return
	}
	if usable {
		certificate.Status = model.CertificateStatusReady
	} else {
		certificate.Status = model.CertificateStatusFailed
	}
	certificate.LastError = trimACMEError(issueErr.Error())
	if _, hmacKey, err := s.certificateEABCredentials(ctx, certificate); err == nil && hmacKey != "" {
		certificate.LastError = strings.ReplaceAll(certificate.LastError, hmacKey, "[已隐藏]")
	}
	if err := s.store.UpdateCertificate(ctx, certificate); err != nil {
		log.Printf("certificate %d: persist issuance failure: %v", certificate.ID, err)
	}
	s.signalConfigurationReconcile()
	s.notifyCertificateIssueFailure(ctx, certificate)
}

func (s *Server) storedCertificateUsable(certificate *model.Certificate) bool {
	key, err := security.DecryptSecret(s.sessionSecret, "certificate-private-key", certificate.PrivateKeyEncrypted)
	if err != nil {
		return false
	}
	material, err := validateCertificateMaterial(certificate.CertificatePEM, certificate.FullchainPEM, key, certificate.Domains, certificateMaterialPolicy{})
	if err != nil {
		return false
	}
	now := time.Now()
	return !now.Before(material.Leaf.NotBefore) && now.Before(material.Leaf.NotAfter)
}

// markCertificateServersForSync makes completed certificate issuance and
// renewal part of desired-state convergence without making certificates
// themselves part of the routing revision. Existing bindings identify every
// Agent that must receive the next certificate revision; forcing drift also
// supersedes an in-flight payload that may still reference the previous one.
func (s *Server) markCertificateServersForSync(ctx context.Context, certificateID int64) {
	if certificateID <= 0 {
		return
	}
	// Wait for any deployment preparation that may have captured the previous
	// certificate revision. Once it releases the lock, forcing drift cannot be
	// overwritten by that stale preparation being marked queued.
	s.deploymentMu.Lock()
	defer s.deploymentMu.Unlock()
	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		log.Printf("certificate %d: list inbounds for configuration sync: %v", certificateID, err)
		return
	}
	bindings, err := s.store.ListInboundCertificateBindings(ctx)
	if err != nil {
		log.Printf("certificate %d: list bindings for configuration sync: %v", certificateID, err)
		return
	}
	boundInboundIDs := map[int64]bool{}
	for _, binding := range bindings {
		if binding.CertificateID != nil && *binding.CertificateID == certificateID {
			boundInboundIDs[binding.InboundID] = true
		}
	}
	serverIDs := map[int64]bool{}
	for _, inbound := range inbounds {
		if !inbound.Enabled || inbound.CertificateMode == model.CertificateModeExternal {
			continue
		}
		if inbound.CertificateID != nil && *inbound.CertificateID == certificateID || boundInboundIDs[inbound.ID] {
			serverIDs[inbound.ServerID] = true
		}
	}
	if len(serverIDs) == 0 {
		return
	}
	revision, err := s.store.ConfigurationRevision(ctx)
	if err != nil || revision == 0 {
		log.Printf("certificate %d: read configuration revision for sync: %v", certificateID, err)
		return
	}
	ids := make([]int64, 0, len(serverIDs))
	for serverID := range serverIDs {
		ids = append(ids, serverID)
	}
	if _, err := s.store.MarkConfigurationSyncPending(ctx, revision, ids); err != nil {
		log.Printf("certificate %d: mark configuration sync pending: %v", certificateID, err)
		return
	}
	for _, serverID := range ids {
		if _, err := s.store.MarkConfigurationSyncDrift(ctx, serverID, revision); err != nil {
			log.Printf("certificate %d: mark server %d configuration drift: %v", certificateID, serverID, err)
		}
	}
	s.publishRealtime("configuration", "deployments", "tasks")
	s.signalConfigurationReconcile()
}

func (s *Server) runDNSCertificateIssue(ctx context.Context, certificate *model.Certificate, renew, resumeManual bool) error {
	if err := os.MkdirAll(s.acmeHome, 0o700); err != nil {
		return fmt.Errorf("create ACME home: %w", err)
	}
	if err := os.Chmod(s.acmeHome, 0o700); err != nil { // #nosec G302 -- ACME home is a private directory and requires its execute bit.
		return fmt.Errorf("secure ACME home: %w", err)
	}
	if !resumeManual {
		eabKeyID, eabHMACKey, err := s.certificateEABCredentials(ctx, certificate)
		if err != nil {
			return err
		}
		output, runErr := s.runACME(ctx, issueACMEArgs(s.acmeHome, *certificate, renew, eabKeyID, eabHMACKey)...)
		records := parseACMEDNSChallenges(output)
		if len(records) == 0 {
			if runErr == nil {
				// The CA may reuse still-valid authorizations, so acme.sh can
				// issue immediately and print no DNS challenge at all.
				stored, err := s.storeFreshlyIssuedACMECertificate(ctx, certificate, output)
				if err != nil {
					return err
				}
				if stored {
					return nil
				}
				return errors.New("acme.sh did not return DNS validation records")
			}
			return fmt.Errorf("start ACME DNS challenge: %s", trimACMEError(output))
		}
		certificate.ValidationRecords = records
		if certificate.ChallengeType == model.CertificateChallengeDNSManual {
			certificate.Status = model.CertificateStatusAwaitingDNS
			certificate.LastError = ""
			return s.store.UpdateCertificate(ctx, certificate)
		}
		if certificate.DNSCredentialID == nil {
			return errors.New("managed DNS certificate has no DNS credential")
		}
		credential, err := s.store.GetDNSCredential(ctx, *certificate.DNSCredentialID)
		if err != nil || !credential.Enabled || credential.VerifiedAt == nil {
			return errors.New("DNS credential is unavailable or not verified")
		}
		cleanups := make([]func(context.Context) error, 0, len(records))
		for _, record := range records {
			zone, err := selectDNSCredentialZone(*credential, record.Name, 0)
			if err != nil {
				return err
			}
			scopedCredential := credentialForDNSZone(*credential, *zone)
			client, err := s.dnsProviderClient(scopedCredential)
			if err != nil {
				return err
			}
			record.CredentialID = credential.ID
			record.CredentialZoneID = zone.ID
			record.TTL = 60
			record.Enabled = true
			if err := validateDNSRecord(scopedCredential, record); err != nil {
				return err
			}
			cleanup, err := createACMEDNSRecord(ctx, client, record)
			if err != nil {
				cleanupACMEDNSChanges(context.WithoutCancel(ctx), cleanups)
				return fmt.Errorf("create ACME DNS record: %w", err)
			}
			if cleanup != nil {
				cleanups = append(cleanups, cleanup)
			}
		}
		defer cleanupACMEDNSChanges(context.WithoutCancel(ctx), cleanups)
		wait := acmeDNSWaitDuration()
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	if err := clearACMEResumeState(s.acmeHome, certificate.PrimaryDomain); err != nil {
		return fmt.Errorf("reset ACME resume state: %w", err)
	}
	output, err := s.runACME(ctx, resumeACMEArgs(s.acmeHome, *certificate)...)
	if err != nil {
		return fmt.Errorf("complete ACME DNS challenge: %s", trimACMEError(output))
	}
	return s.installAndStoreACMECertificate(ctx, certificate)
}

func issueACMEArgs(home string, certificate model.Certificate, renew bool, eabKeyID, eabHMACKey string) []string {
	args := []string{"--home", home, "--config-home", home, "--server", certificate.ACMECA, "--issue", "--keylength", "ec-256", "--dns", "--yes-I-know-dns-manual-mode-enough-go-ahead-please"}
	if renew {
		args = append(args, "--force")
	}
	if certificate.AccountEmail != "" {
		args = append(args, "--accountemail", certificate.AccountEmail)
	}
	if certificate.ACMECA == "google" && eabKeyID != "" && eabHMACKey != "" {
		args = append(args, "--eab-kid", eabKeyID, "--eab-hmac-key", eabHMACKey)
	}
	for _, domain := range certificate.Domains {
		args = append(args, "-d", domain)
	}
	return args
}

func (s *Server) certificateEABCredentials(ctx context.Context, certificate *model.Certificate) (string, string, error) {
	if certificate.ACMECA != "google" {
		return "", "", nil
	}
	if certificate.GoogleEABCredentialID != nil {
		credential, err := s.store.GetGoogleEABCredential(ctx, *certificate.GoogleEABCredentialID)
		if err != nil {
			return "", "", errors.New("已保存的 Google EAB 不存在，请重新选择")
		}
		value, err := security.DecryptSecret(s.sessionSecret, googleEABHMACKeyPurpose, credential.HMACKeyEncrypted)
		if err != nil {
			return "", "", errors.New("已保存的 Google EAB 无法读取，请删除后重新添加")
		}
		return credential.KeyID, value, nil
	}
	if certificate.EABKeyID == "" || certificate.EABHMACKeyEncrypted == "" {
		return "", "", errors.New("Google Trust Services 需要 EAB，请先填写 Key ID 和 HMAC Key")
	}
	value, err := security.DecryptSecret(s.sessionSecret, certificateEABHMACKeyPurpose, certificate.EABHMACKeyEncrypted)
	if err != nil {
		return "", "", errors.New("Google EAB 信息无法读取，请重新填写 Key ID 和 HMAC Key")
	}
	return certificate.EABKeyID, value, nil
}

// clearACMEResumeState removes per-run state that acme.sh keeps in the ECC
// domain config and would otherwise replay on the DNS-manual --renew step.
// acme.sh saves only Le_OrderFinalize for the order the --issue step created
// and keeps the previous issuance's Le_LinkOrder, so a CA that answers
// finalize with "processing" would be polled through an old, invalid order;
// without the link acme.sh uses the finalize response's Location header.
// --install-cert also records its destination paths, which point into a
// Controller staging directory that is deleted after every install, so a
// later --renew would fail copying the new certificate there.
func clearACMEResumeState(home, primaryDomain string) error {
	domain := strings.TrimSpace(primaryDomain)
	if domain == "" || strings.ContainsAny(domain, `/\`) || domain == "." || domain == ".." {
		return errors.New("invalid ACME primary domain")
	}
	path := filepath.Join(home, domain+"_ecc", domain+".conf")
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	content, err := os.ReadFile(path) // #nosec G304 -- fixed acme.sh domain config inside the private ACME home.
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(content), "\n")
	kept := make([]string, 0, len(lines))
	removed := false
	for _, line := range lines {
		if acmeResumeStateLine(line) {
			removed = true
			continue
		}
		kept = append(kept, line)
	}
	if !removed {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".conf-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(strings.Join(kept, "")); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

var acmeResumeStateKeys = []string{"Le_LinkOrder", "Le_RealCertPath", "Le_RealCACertPath", "Le_RealKeyPath", "Le_RealFullChainPath", "Le_ReloadCmd"}

func acmeResumeStateLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	for _, key := range acmeResumeStateKeys {
		if strings.HasPrefix(trimmed, key+"=") {
			return true
		}
	}
	return false
}

func resumeACMEArgs(home string, certificate model.Certificate) []string {
	args := []string{"--home", home, "--config-home", home, "--server", certificate.ACMECA, "--renew", "--force", "--ecc", "--yes-I-know-dns-manual-mode-enough-go-ahead-please", "-d", certificate.PrimaryDomain}
	return args
}

func (s *Server) installAndStoreACMECertificate(ctx context.Context, certificate *model.Certificate) error {
	certificatePEM, fullchainPEM, privateKeyPEM, err := s.installACMECertificateMaterial(ctx, certificate)
	if err != nil {
		return err
	}
	return s.storeCertificateMaterial(ctx, certificate, certificatePEM, fullchainPEM, privateKeyPEM, certificateMaterialPolicy{})
}

// storeFreshlyIssuedACMECertificate stores the certificate acme.sh issued in
// the run whose output is given, when there is one. It reports false, without
// touching anything, when the run did not issue a certificate, so a leftover
// certificate in the ACME home is never installed in its place. Once the run
// reports an issuance, the installed material must match the requested
// domains and private key and be inside its validity window.
func (s *Server) storeFreshlyIssuedACMECertificate(ctx context.Context, certificate *model.Certificate, output string) (bool, error) {
	if !acmeIssuedPattern.MatchString(output) {
		return false, nil
	}
	certificatePEM, fullchainPEM, privateKeyPEM, err := s.installACMECertificateMaterial(ctx, certificate)
	if err != nil {
		return false, err
	}
	material, err := validateCertificateMaterial(certificatePEM, fullchainPEM, privateKeyPEM, certificate.Domains, certificateMaterialPolicy{})
	if err != nil {
		return false, fmt.Errorf("acme.sh issued a certificate that cannot be used: %w", err)
	}
	if now := time.Now(); now.Before(material.Leaf.NotBefore) || !now.Before(material.Leaf.NotAfter) {
		return false, errors.New("acme.sh issued a certificate outside its validity period")
	}
	if err := s.storeCertificateMaterial(ctx, certificate, certificatePEM, fullchainPEM, privateKeyPEM, certificateMaterialPolicy{}); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Server) installACMECertificateMaterial(ctx context.Context, certificate *model.Certificate) (string, string, string, error) {
	workDir, err := os.MkdirTemp(s.acmeHome, "install-")
	if err != nil {
		return "", "", "", err
	}
	defer os.RemoveAll(workDir)
	if err := os.Chmod(workDir, 0o700); err != nil { // #nosec G302 -- certificate staging uses a private traversable directory.
		return "", "", "", err
	}
	certPath := filepath.Join(workDir, "cert.pem")
	fullchainPath := filepath.Join(workDir, "fullchain.pem")
	keyPath := filepath.Join(workDir, "privkey.pem")
	args := []string{"--home", s.acmeHome, "--config-home", s.acmeHome, "--install-cert", "--ecc", "-d", certificate.PrimaryDomain, "--cert-file", certPath, "--fullchain-file", fullchainPath, "--key-file", keyPath}
	if output, err := s.runACME(ctx, args...); err != nil {
		return "", "", "", fmt.Errorf("install ACME certificate: %s", trimACMEError(output))
	}
	certificatePEM, err := os.ReadFile(certPath) // #nosec G304 -- fixed file in a private controller-created directory.
	if err != nil {
		return "", "", "", err
	}
	fullchainPEM, err := os.ReadFile(fullchainPath) // #nosec G304 -- fixed file in a private controller-created directory.
	if err != nil {
		return "", "", "", err
	}
	privateKeyPEM, err := os.ReadFile(keyPath) // #nosec G304 -- fixed file in a private controller-created directory.
	if err != nil {
		return "", "", "", err
	}
	return string(certificatePEM), string(fullchainPEM), string(privateKeyPEM), nil
}

func (s *Server) runACME(ctx context.Context, args ...string) (string, error) {
	s.acmeRunMu.Lock()
	defer s.acmeRunMu.Unlock()
	var output string
	var err error
	for attempt := 1; attempt <= acmeNonceRetryLimit; attempt++ {
		if attempt > 1 {
			timer := time.NewTimer(acmeNonceRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return output, ctx.Err()
			case <-timer.C:
			}
		}
		output, err = s.execACME(ctx, args...)
		if err == nil || !acmeNonceReused(output) || attempt == acmeNonceRetryLimit {
			return output, err
		}
		log.Printf("acme: nonce already used, retrying")
	}
	return output, err
}

func (s *Server) execACME(ctx context.Context, args ...string) (string, error) {
	commandCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, s.acmeCommand, args...) // #nosec G204,G702 -- binary path is local startup configuration; validated values are passed as separate arguments without a shell.
	cmd.Env = append(os.Environ(), "LE_WORKING_DIR="+s.acmeHome)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func acmeNonceReused(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "badnonce") || strings.Contains(lower, "nonce has already been used")
}

func certificateNonceFailureRetryable(certificate *model.Certificate, now time.Time) bool {
	if certificate == nil || !acmeNonceReused(certificate.LastError) {
		return false
	}
	if certificate.LastRenewalAttemptAt == nil {
		return true
	}
	return now.Sub(*certificate.LastRenewalAttemptAt) >= certificateNonceRetryCooldown
}

func parseACMEDNSChallenges(output string) []model.DNSRecord {
	var records []model.DNSRecord
	pendingDomain := ""
	for _, line := range strings.Split(output, "\n") {
		if match := acmeDomainPattern.FindStringSubmatch(line); len(match) == 2 {
			pendingDomain = normalizeDomainName(match[1])
			continue
		}
		if match := acmeTXTValuePattern.FindStringSubmatch(line); len(match) == 2 && pendingDomain != "" {
			records = append(records, model.DNSRecord{Type: "TXT", Name: pendingDomain, Content: strings.TrimSpace(match[1]), TTL: 60, Enabled: true})
			pendingDomain = ""
		}
	}
	return records
}

func createACMEDNSRecord(ctx context.Context, client dnsProviderClient, record model.DNSRecord) (func(context.Context) error, error) {
	existing, err := client.ListRecords(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range existing {
		line := strings.TrimSpace(item.Line)
		defaultLine := line == "" || line == model.HuaweiDNSDefaultLine || line == model.AliDNSDefaultLine || line == model.TencentDNSDefaultLine
		if strings.EqualFold(item.Type, record.Type) && normalizeDomainName(item.Name) == normalizeDomainName(record.Name) && item.Content == record.Content && defaultLine {
			return nil, nil
		}
	}
	if huawei, ok := client.(*huaweiDNSProvider); ok {
		return huawei.addTXTValue(ctx, record, existing)
	}
	saved, err := client.UpsertRecord(ctx, record)
	if err != nil {
		if saved.ID != "" {
			_ = client.DeleteRecord(context.WithoutCancel(ctx), saved.ID)
		}
		return nil, err
	}
	if saved.ID == "" {
		return nil, errors.New("DNS provider did not return a record id")
	}
	return func(cleanupCtx context.Context) error { return client.DeleteRecord(cleanupCtx, saved.ID) }, nil
}

func cleanupACMEDNSChanges(ctx context.Context, cleanups []func(context.Context) error) {
	for index := len(cleanups) - 1; index >= 0; index-- {
		if err := cleanups[index](ctx); err != nil {
			log.Printf("certificate DNS cleanup error=%v", err)
		}
	}
}

func acmeDNSWaitDuration() time.Duration {
	raw := strings.TrimSpace(os.Getenv("OBOARD_ACME_DNS_WAIT_SECONDS"))
	if raw == "" {
		return 30 * time.Second
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds < 0 || seconds > 3600 {
		return 30 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

func trimACMEError(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 4000 {
		value = trimUTF8SuffixBytes(value, 4000)
	}
	if value == "" {
		return "acme.sh failed without output"
	}
	return value
}

func trimUTF8SuffixBytes(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	start := len(value) - maxBytes
	for start < len(value) && !utf8.RuneStart(value[start]) {
		start++
	}
	return value[start:]
}

func (s *Server) StartCertificateRenewal(ctx context.Context) {
	s.recoverInterruptedCertificates(ctx)
	s.renewCertificates(ctx)
	ticker := time.NewTicker(certificateRenewalInterval)
	defer ticker.Stop()
	recoveryTicker := time.NewTicker(2 * time.Minute)
	defer recoveryTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-recoveryTicker.C:
			s.recoverInterruptedCertificates(ctx)
		case <-ticker.C:
			s.recoverInterruptedCertificates(ctx)
			s.renewCertificates(ctx)
		}
	}
}

func (s *Server) renewCertificates(ctx context.Context) {
	certificates, err := s.store.ListCertificates(ctx)
	if err != nil {
		log.Printf("certificate renewal: list certificates: %v", err)
		return
	}
	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		log.Printf("certificate renewal: list inbounds: %v", err)
		return
	}
	now := time.Now()
	s.archiveExpiredUnusedInboundCertificates(ctx, certificates, inbounds, now)
	deadline := now.Add(30 * 24 * time.Hour)
	renewalDeadline := now.Add(14 * 24 * time.Hour)
	for i := range certificates {
		certificate := &certificates[i]
		if certificate.IssuanceOrigin == model.CertificateOriginInbound && !inboundUsesCertificate(inbounds, *certificate) {
			continue
		}
		if (certificate.Status != model.CertificateStatusReady && certificate.Status != model.CertificateStatusFailed) || certificate.NotAfter == nil || certificate.NotAfter.After(deadline) {
			continue
		}
		if !certificate.AutoRenew || certificate.ChallengeType == model.CertificateChallengeDNSManual || certificate.ChallengeType == "imported" {
			s.notifyCertificateExpiring(ctx, certificate)
			continue
		}
		if certificate.NotAfter.After(renewalDeadline) {
			continue
		}
		if certificate.LastRenewalAttemptAt != nil && now.Sub(*certificate.LastRenewalAttemptAt) < certificateRenewalInterval {
			continue
		}
		if err := s.startACMECertificateIssue(ctx, certificate, true, false); err != nil {
			log.Printf("certificate renewal id=%d error=%v", certificate.ID, err)
		}
	}
}

func (s *Server) archiveExpiredUnusedInboundCertificates(ctx context.Context, certificates []model.Certificate, inbounds []model.Inbound, now time.Time) {
	for i := range certificates {
		certificate := &certificates[i]
		if certificate.IssuanceOrigin != model.CertificateOriginInbound || certificate.Status == model.CertificateStatusArchived || certificate.Status == model.CertificateStatusIssuing || certificate.Status == model.CertificateStatusAwaitingDNS {
			continue
		}
		if certificate.NotAfter == nil || certificate.NotAfter.After(now) || inboundUsesCertificate(inbounds, *certificate) {
			continue
		}
		previousStatus, previousRenew, previousError := certificate.Status, certificate.AutoRenew, certificate.LastError
		certificate.Status = model.CertificateStatusArchived
		certificate.AutoRenew = false
		certificate.LastError = ""
		if err := s.store.UpdateCertificate(ctx, certificate); err != nil {
			log.Printf("certificate %d: archive unused inbound certificate: %v", certificate.ID, err)
			certificate.Status, certificate.AutoRenew, certificate.LastError = previousStatus, previousRenew, previousError
			continue
		}
		log.Printf("certificate %d: archived unused inbound certificate %s", certificate.ID, certificate.PrimaryDomain)
	}
}

func inboundUsesCertificate(inbounds []model.Inbound, certificate model.Certificate) bool {
	for _, inbound := range inbounds {
		if inbound.CertificateID != nil && *inbound.CertificateID == certificate.ID {
			return true
		}
		switch inbound.CertificateMode {
		case model.CertificateModeExternal, model.CertificateModeExplicit:
			continue
		case model.CertificateModeAuto, model.CertificateModeExact, model.CertificateModeWildcard:
		default:
			if !inbound.TLS {
				continue
			}
		}
		domain := inboundCertificateDomain(inbound)
		if domain != "" && certificateDomainCovered(certificate.Domains, domain) {
			return true
		}
	}
	return false
}
