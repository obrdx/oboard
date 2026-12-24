package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/OboardProject/oboard/internal/backup"
	"github.com/OboardProject/oboard/internal/controller"
	oboardlog "github.com/OboardProject/oboard/internal/logging"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
	"github.com/OboardProject/oboard/internal/version"
)

const defaultListenAddress = ":2787"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	showVersionJSON := flag.Bool("version-json", false, "print machine-readable version and exit")
	addr := flag.String("addr", env("OBOARD_ADDR", defaultListenAddress), "HTTP listen address")
	dbPath := flag.String("db", env("OBOARD_DB", "./data/oboard.sqlite"), "SQLite database path")
	staticDir := flag.String("static", env("OBOARD_STATIC", "./web/dist"), "web static directory")
	basePath := flag.String("base-path", env("OBOARD_BASE_PATH", ""), "URL path prefix for every Controller endpoint, for example /abc")
	secret := flag.String("session-secret", env("OBOARD_SESSION_SECRET", ""), "session signing secret")
	autoAdmin := flag.Bool("auto-admin", envBool("OBOARD_AUTO_ADMIN", true), "create the first admin automatically when no admin exists")
	adminUsername := flag.String("admin-username", env("OBOARD_ADMIN_USERNAME", "admin"), "first admin username when auto-admin is enabled")
	adminPassword := flag.String("admin-password", env("OBOARD_ADMIN_PASSWORD", ""), "first admin password; empty generates a random one-time password printed once")
	flag.Parse()
	if *showVersionJSON {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"version": version.Version, "build": version.Build, "commit": version.Commit, "date": version.Date})
		return
	}
	if *showVersion {
		log.Println("OBoard Controller", version.String())
		return
	}
	configureRuntimeMemory()
	logOutput, err := parseLogOutput(os.Getenv("OBOARD_LOG_OUTPUT"))
	if err != nil {
		log.Fatal(err)
	}
	logPath := env("OBOARD_LOG_FILE", filepath.Join(filepath.Dir(*dbPath), "logs", "controller.log"))
	var logManager *oboardlog.Manager
	if logOutput != "stdout" {
		logManager, err = oboardlog.New(logPath, oboardlog.Config{MaxBytes: int64(envInt("OBOARD_LOG_MAX_MB", 32)) << 20, Backups: envInt("OBOARD_LOG_BACKUPS", 5)})
		if err != nil {
			log.Fatal(err)
		}
		defer logManager.Close()
	}
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds | log.LUTC)
	log.SetOutput(controllerLogWriter(logOutput, os.Stdout, logManager))
	if err := validateSessionSecret(*secret); err != nil {
		log.Fatal(err)
	}
	normalizedBasePath, err := controller.NormalizeBasePath(*basePath)
	if err != nil {
		log.Fatal(err)
	}
	if dbDir := filepath.Dir(*dbPath); dbDir != "." && dbDir != "" {
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			log.Fatal(err)
		}
	}
	backupDir := env("OBOARD_BACKUP_DIR", filepath.Join(filepath.Dir(*dbPath), "backups"))
	acmeHome := env("OBOARD_ACME_HOME", filepath.Join(filepath.Dir(*dbPath), "acme"))
	if err := backup.ApplyPendingRestore(backup.Config{Root: backupDir, DatabasePath: *dbPath, HistoryDatabasePath: store.HistoryPathFor(*dbPath), ACMEHome: acmeHome, MasterSecret: *secret}); err != nil {
		log.Fatal(err)
	}
	sqliteOptions := store.DefaultSQLiteOptions()
	// Default is 8 open / 4 idle readers. Burst readers retire automatically
	// after ConnMaxIdleTime so their SQLite page caches return to the OS.
	sqliteOptions.MaxOpenConns = envIntRange("OBOARD_SQLITE_MAX_OPEN_CONNS", sqliteOptions.MaxOpenConns, 1, 16)
	if sqliteOptions.MaxIdleConns > sqliteOptions.MaxOpenConns {
		sqliteOptions.MaxIdleConns = sqliteOptions.MaxOpenConns
	}
	sqliteOptions.BusyTimeout = time.Duration(envIntRange("OBOARD_SQLITE_BUSY_TIMEOUT_MS", int(sqliteOptions.BusyTimeout/time.Millisecond), 1000, 30000)) * time.Millisecond
	sqliteOptions.CacheKB = envIntRange("OBOARD_SQLITE_CACHE_KB", sqliteOptions.CacheKB, 2048, 262144)
	if mmapMB := envIntRange("OBOARD_SQLITE_MMAP_MB", int(sqliteOptions.MmapBytes>>20), 0, 256); mmapMB == 0 {
		sqliteOptions.DisableMmap = true
		sqliteOptions.MmapBytes = 0
	} else {
		sqliteOptions.MmapBytes = int64(mmapMB) << 20
	}
	db, err := store.OpenWithOptions(*dbPath, sqliteOptions)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	if err := db.MigrateAIProvidersV2(context.Background(), *secret); err != nil {
		log.Fatalf("migrate AI providers: %v", err)
	}
	if *autoAdmin {
		if err := ensureFirstAdmin(context.Background(), db, *adminUsername, *adminPassword); err != nil {
			log.Fatal(err)
		}
	}
	app := controller.New(db, *secret, *staticDir, normalizedBasePath, logManager)
	if err := app.ConfigureOProtoFence(*dbPath + ".oproto-generation"); err != nil {
		log.Printf("load OProto receive-generation floor: %v", err)
	}
	if err := app.InitializeProxyCredentials(context.Background()); err != nil {
		log.Fatalf("initialize proxy credentials: %v", err)
	}
	defer app.Close()
	geoIPDir := env("OBOARD_GEOIP_DIR", filepath.Join(filepath.Dir(filepath.Dir(*dbPath)), "downloads", "geoip"))
	if err := app.ConfigureGeoIP(geoIPDir); err != nil {
		log.Printf("configure IP geolocation: %v", err)
	}
	app.ConfigureControllerUpdates(*dbPath, *addr)
	app.ConfigureControllerBackups(*dbPath)
	app.ConfigureStealthTransport(*dbPath)
	if err := app.ApplyRuntimeSettings(context.Background()); err != nil {
		log.Printf("apply runtime settings: %v", err)
	}
	if _, err := app.PruneDisabledProxyPaths(context.Background(), 0); err != nil {
		log.Printf("prune disabled proxy paths on startup: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	geoRefreshDone := make(chan struct{})
	go func() {
		defer close(geoRefreshDone)
		app.RefreshGeoIPHistory(ctx)
	}()
	defer func() {
		stop()
		<-geoRefreshDone
	}()
	aiWorkerSocket := env("OBOARD_AI_WORKER_SOCKET", "/run/oboard/ai-worker/rpc.sock")
	if err := app.StartAIWorkerRPC(ctx, aiWorkerSocket); err != nil {
		log.Printf("configure AI Worker RPC: %v", err)
	}
	pluginWorkerSocket := env("OBOARD_PLUGIN_WORKER_SOCKET", "/run/oboard/plugin-worker/rpc.sock")
	if err := app.StartPluginWorkerRPC(ctx, pluginWorkerSocket); err != nil {
		log.Printf("configure Plugin Worker RPC: %v", err)
	}
	go app.StartPluginScheduler(ctx)
	app.SetControllerBackupRestart(stop)
	if err := app.StartStealthTransport(ctx); err != nil {
		log.Printf("stealth agent transport: %v", err)
	}
	go app.StartMonitor(ctx)
	app.StartGlobalProbes(ctx)
	go app.StartProbeMonitors(ctx)
	go app.StartVPNGate(ctx)
	go app.StartDNSDDNS(ctx)
	go app.StartCertificateRenewal(ctx)
	go app.StartControllerUpdates(ctx)
	go app.StartControllerBackups(ctx)
	go app.StartDatabaseMaintenance(ctx)
	go app.StartRecoveryDeploymentWorker(ctx)
	go app.StartAccessChangeWorker(ctx)
	go app.StartAuthorizationSyncWorker(ctx)
	go app.StartRuntimeUsersSyncWorker(ctx)
	go app.StartAccessLifecycleWorker(ctx)
	go app.StartAccessDeadlineScheduler(ctx)
	go app.StartConfigurationReconciler(ctx)
	go app.StartForwardClusterEvaluator(ctx)
	go app.StartSubscriptionPlanReconciler(ctx)
	go app.StartTaskRecoveryScan(ctx)
	go app.StartServerDeletionWorker(ctx)
	app.StartCFMeshWorker(ctx)
	go app.StartAuditRiskWorker(ctx)
	go app.StartPlanRuleReconciler(ctx)
	go app.StartRoutingRuleSetRefresh(ctx)
	if err := app.StartProfiling(ctx, env("OBOARD_PPROF_ADDR", "")); err != nil {
		log.Printf("disable profiling endpoints: %v", err)
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	log.Printf("OBoard controller listening on %s%s", *addr, app.BasePath())
	if err := serveController(ctx, srv, listener, 10*time.Second); err != nil {
		log.Fatalf("controller stopped: %v", err)
	}
}

func serveController(ctx context.Context, srv *http.Server, listener net.Listener, timeout time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	shutdownDone := make(chan error, 1)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		if err != nil {
			_ = srv.Close()
		}
		shutdownDone <- err
	}()
	err := srv.Serve(listener)
	cancel()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	// Serve returns as soon as Shutdown closes the listener, before active
	// requests finish using the application and database.
	return errors.Join(err, <-shutdownDone)
}

func parseLogOutput(value string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(value))
	if mode == "" {
		mode = "both"
	}
	switch mode {
	case "stdout", "file", "both":
		return mode, nil
	default:
		return "", errors.New("OBOARD_LOG_OUTPUT must be stdout, file, or both")
	}
}

type redactedWriterFunc func([]byte) (int, error)

func (f redactedWriterFunc) Write(p []byte) (int, error) { return f(p) }

func controllerLogWriter(mode string, stdout, file io.Writer) io.Writer {
	switch mode {
	case "stdout":
		return oboardlog.NewRedactingWriter(stdout)
	case "file":
		return file
	default:
		if manager, ok := file.(*oboardlog.Manager); ok {
			// Redact once before fanning out to stdout and the managed file sink.
			return oboardlog.NewRedactingWriter(io.MultiWriter(stdout, redactedWriterFunc(manager.WriteRedacted)))
		}
		return io.MultiWriter(oboardlog.NewRedactingWriter(stdout), file)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	switch os.Getenv(key) {
	case "1", "true", "TRUE", "yes", "YES", "on", "ON":
		return true
	case "0", "false", "FALSE", "no", "NO", "off", "OFF":
		return false
	default:
		return fallback
	}
}

func envInt(key string, fallback int) int {
	value, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key)))
	if err != nil || value < 0 {
		return fallback
	}
	return value
}

func envIntRange(key string, fallback, minimum, maximum int) int {
	value, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key)))
	if err != nil || value < minimum || value > maximum {
		return fallback
	}
	return value
}

const minSessionSecretLen = 32

func validateSessionSecret(value string) error {
	secret := strings.TrimSpace(value)
	if secret == "" {
		return errors.New("OBOARD_SESSION_SECRET is required")
	}
	// Session secret also keys AES-GCM for DNS credentials and certificate
	// private keys, so reject short values that are trivial to brute-force.
	if len(secret) < minSessionSecretLen {
		return fmt.Errorf("OBOARD_SESSION_SECRET must be at least %d characters", minSessionSecretLen)
	}
	return nil
}

func ensureFirstAdmin(ctx context.Context, db *store.Store, username, password string) error {
	if username == "" {
		username = "admin"
	}
	passwordFromEnv := strings.TrimSpace(password) != ""
	if !passwordFromEnv {
		// Never default to a well-known password. Generate a one-time random
		// password and print it once so first-boot installs remain secure.
		generated, err := security.RandomToken(18)
		if err != nil {
			return err
		}
		password = generated
	}
	hash, err := security.HashPassword(password)
	if err != nil {
		return err
	}
	uid, err := security.RandomUUID()
	if err != nil {
		return err
	}
	upass, err := security.RandomToken(18)
	if err != nil {
		return err
	}
	sub, err := security.RandomToken(24)
	if err != nil {
		return err
	}
	u := &model.User{Username: username, Nickname: username, PasswordHash: hash, Role: model.RoleAdmin, Status: "active", ProxyUUID: uid, ProxyPassword: upass, SubscriptionToken: sub}
	created, err := db.BootstrapAdmin(ctx, u)
	if err != nil {
		return err
	}
	if !created {
		return nil
	}
	_ = db.AddAudit(ctx, model.AuditLog{ActorID: &u.ID, Action: "auto_admin", Target: "user", Detail: username})
	log.Println("============================================================")
	log.Println("OBoard first administrator has been created")
	log.Printf("Username: %s", username)
	if passwordFromEnv {
		log.Println("Password: using OBOARD_ADMIN_PASSWORD from environment; not printed.")
	} else {
		log.Printf("One-time password: %s", password)
		log.Println("This password is shown only once. Log in and change it immediately.")
	}
	log.Println("============================================================")
	return nil
}

const (
	defaultControllerGCPercent   = 50
	minAutoMemoryLimitBytes      = 128 << 20
	cgroupMemoryMaxPath          = "/sys/fs/cgroup/memory.max"
	autoMemoryLimitPercent       = 75
)

func configureRuntimeMemory() {
	if strings.TrimSpace(os.Getenv("GOGC")) == "" {
		debug.SetGCPercent(defaultControllerGCPercent)
	}
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return
	}
	if limit, ok := detectCgroupMemoryLimit(cgroupMemoryMaxPath); ok {
		debug.SetMemoryLimit(limit)
	}
}

func detectCgroupMemoryLimit(path string) (int64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	text := strings.TrimSpace(string(raw))
	if text == "" || strings.EqualFold(text, "max") {
		return 0, false
	}
	total, err := strconv.ParseInt(text, 10, 64)
	if err != nil || total <= 0 {
		return 0, false
	}
	target := (total / 100) * autoMemoryLimitPercent
	if target < minAutoMemoryLimitBytes {
		target = minAutoMemoryLimitBytes
	}
	if target >= total {
		return 0, false
	}
	return target, true
}
