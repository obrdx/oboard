package controller

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBinaryOnlyControllerReleaseAssets(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate repository")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	required := map[string][]string{
		"scripts/build-release.sh":                                 {"create_tar_archive \"$stage\" \"$archive\" bin/oboard-controller bin/oboard-controller-updater bin/oboard-ai-worker bin/oboard-plugin-worker web downloads", "create_tar_archive \"$stage\" \"$archive\" bin deploy", "verify_subscription_relay_archive", "tar -xOzf \"$archive\" bin/oboard-subscription-relay >/dev/null", "${arch}_install.tar.gz", "package_subscription_relay", "relay-release/oboard-subscription-relay-", "subscription-relay-sha256s.txt", "install-subscription-relay.sh", "deploy/systemd", "deploy/openrc"},
		"internal/controller/assets/install-subscription-relay.sh": {"OBOARD_SUBSCRIPTION_RELAY_ENROLLMENT_TOKEN", "stored_relay_secret", "OBOARD_SUBSCRIPTION_RELAY_ADDR:-${stored_relay_addr:-:2777}", "${CONTROLLER_URL%/}/downloads", "subscription-relay-sha256s.txt", "oboard-subscription-relay-updater.service", "OBOARD_ACTION", "mktemp -d \"$INSTALL_DIR/.update.XXXXXX\"", "bin/oboard-subscription-relay", "[1/4] 检查运行环境", "[2/4] 从主控下载中继组件", "[3/4] 校验并安装中继组件", "[4/4] 接入主控并启动中继服务", "--progress-bar", "%{speed_download}", "OBoard 订阅中继操作未完成", "OBoard 订阅中继安装完成", "OBoard 订阅中继更新完成"},
		"scripts/install.sh":                                       {"OBOARD_UPDATE_CHANNEL", "oboard-controller-updater", "install_component controller", "prepare_controller_updater_runtime", "uninstall_controller", "OBOARD_PURGE_DATA", "resolve_purge_data", "drain_piped_script", "enable-plugins", "want_plugin_runtime"},
		"scripts/verify-release.sh":                                {"Testing Controller", "Building Web UI", "Building current-platform binaries", "cmd/controller-updater"},
		"scripts/fetch-agent-release.sh":                           {"OBOARD_RELEASE_PUBLIC_KEY", "release-manifest.json.sig", "OBOARD_AGENT_CHANNEL", "OBOARD_AGENT_EXPECTED_COMMIT"},
		".github/workflows/dev-build.yml":                          {"contents: write", "client-id: ${{ vars.OBOARD_RELEASE_APP_ID }}", "gh api repos/obrdx/oboard-agent/commits/main", "OBOARD_AGENT_CHANNEL: dev", "OBOARD_AGENT_EXPECTED_COMMIT", "controller-release-manifest.json", "gh release upload dev", "gh release edit dev", "gh release create dev", "--clobber"},
		".github/workflows/prerelease.yml":                         {"contents: write", "client-id: ${{ vars.OBOARD_RELEASE_APP_ID }}", "OBOARD_AGENT_CHANNEL: release", "gh release create"},
		".github/workflows/release.yml":                            {"contents: write", "client-id: ${{ vars.OBOARD_RELEASE_APP_ID }}", "OBOARD_AGENT_CHANNEL: release", "gh release create"},
	}
	for name, fragments := range required {
		content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, fragment := range fragments {
			if !strings.Contains(string(content), fragment) {
				t.Errorf("%s missing %q", name, fragment)
			}
		}
	}

	for _, name := range []string{
		".dockerignore",
		".github/workflows/ci.yml",
		"deploy/docker",
		"deploy/docker-compose.yml",
		"deploy/docker/Dockerfile.controller",
		"deploy/docker/entrypoint.sh",
		"scripts/build-docker.sh",
		"scripts/install-docker.sh",
		"scripts/prepare-docker-downloads.sh",
		"scripts/update-docker.sh",
	} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); !os.IsNotExist(err) {
			t.Errorf("removed Controller asset still exists: %s", name)
		}
	}

	for name, fragments := range map[string][]string{
		"scripts/build-release.sh":         {"deploy/docker", "install-docker", "update-docker"},
		"scripts/install.sh":               {"OBOARD_DOCKER", "OBOARD_INSTALL_METHOD", "install-docker", "docker compose"},
		".github/workflows/dev-build.yml":  {"docker/", "ghcr.io", "packages: write", "Docker", "app-id:", "container:", "services:", "gh release delete dev"},
		".github/workflows/prerelease.yml": {"docker/", "ghcr.io", "packages: write", "Docker", "app-id:", "container:", "services:"},
		".github/workflows/release.yml":    {"docker/", "ghcr.io", "packages: write", "Docker", "app-id:", "container:", "services:"},
	} {
		content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		for _, fragment := range fragments {
			if strings.Contains(string(content), fragment) {
				t.Errorf("%s still contains removed Controller Docker fragment %q", name, fragment)
			}
		}
	}
	installer, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(installer), "controller_public_url") || !strings.Contains(string(installer), "controller_agent_url") {
		t.Fatal("binary installer contains a stale Controller URL helper reference")
	}

	if bash, err := exec.LookPath("bash"); err == nil {
		for _, name := range []string{"scripts/build-release.sh", "scripts/install.sh", "internal/controller/assets/install-subscription-relay.sh", "scripts/update.sh", "scripts/deploy-test-controller.sh"} {
			path := filepath.Join(root, filepath.FromSlash(name))
			if output, err := exec.Command(bash, "-n", path).CombinedOutput(); err != nil {
				t.Fatalf("%s syntax error: %v\n%s", name, err, output)
			}
		}
	}
	if dash, err := exec.LookPath("dash"); err == nil {
		for _, name := range []string{"scripts/install.sh", "internal/controller/assets/install-subscription-relay.sh", "scripts/update.sh"} {
			path := filepath.Join(root, filepath.FromSlash(name))
			if output, err := exec.Command(dash, "-n", path).CombinedOutput(); err != nil {
				t.Fatalf("%s POSIX shell syntax error: %v\n%s", name, err, output)
			}
		}
	}
}

func TestBinaryInstallerUninstallConsumesPipedScript(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate repository")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	content, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// Redirect persisted-installation lookups at nonexistent paths so the
	// harness does not depend on the host, and use an installation root that
	// passes normalize_install_dir on every platform (t.TempDir() lives under
	// /tmp on Linux, which the installer rejects).
	script := strings.ReplaceAll(string(content), "/etc/systemd/system/oboard-controller.service", filepath.Join(t.TempDir(), "missing-controller.service"))
	script = strings.ReplaceAll(script, "/etc/init.d/oboard-controller", filepath.Join(t.TempDir(), "missing-controller"))
	content = []byte(script)
	fakeBin := t.TempDir()
	if err := os.WriteFile(filepath.Join(fakeBin, "id"), []byte("#!/bin/sh\n[ \"${1:-}\" = -u ] && { echo 0; exit 0; }\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash")
	command.Env = controllerTestEnv(
		"INSTALL_DIR="+fmt.Sprintf("/opt/oboard-test-%d", os.Getpid()),
		"OBOARD_ACTION=uninstall",
		"VERSION=",
		"PATH="+fakeBin+":"+os.Getenv("PATH"),
	)
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	var writeErr error
	for offset := 0; offset < len(content); offset += 256 {
		end := min(offset+256, len(content))
		if _, writeErr = stdin.Write(content[offset:end]); writeErr != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	closeErr := stdin.Close()
	waitErr := command.Wait()
	if writeErr != nil || closeErr != nil {
		t.Fatalf("installer stopped reading its pipe: write=%v close=%v\n%s", writeErr, closeErr, output.String())
	}
	if waitErr != nil || !strings.Contains(output.String(), "无需卸载") {
		t.Fatalf("empty uninstall failed: %v\n%s", waitErr, output.String())
	}
}

func TestBinaryInstallerUninstallDataPolicy(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate repository")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	content, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	original := extractShellFunction(t, string(content), "uninstall_controller")
	resolver := extractShellFunction(t, string(content), "resolve_purge_data")

	for _, test := range []struct {
		name  string
		purge bool
	}{
		{name: "preserve data"},
		{name: "purge data", purge: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			temp := t.TempDir()
			paths := controllerUninstallTestPaths{
				install: filepath.Join(temp, "oboard"),
				run:     filepath.Join(temp, "run", "oboard"),
				systemd: filepath.Join(temp, "etc", "systemd", "system"),
				init:    filepath.Join(temp, "etc", "init.d"),
			}
			for _, path := range []string{
				filepath.Join(paths.install, "oboard-controller"),
				filepath.Join(paths.install, "oboard-controller-updater"),
				filepath.Join(paths.install, "config", "controller.env"),
				filepath.Join(paths.install, "data", "oboard.sqlite"),
				filepath.Join(paths.install, "data", "controller-update", "status.json"),
				filepath.Join(paths.install, "web", "dist", "index.html"),
				filepath.Join(paths.install, "downloads", "release-manifest.json"),
				filepath.Join(paths.install, "tools", "acme.sh"),
				filepath.Join(paths.run, "controller-updater.sock"),
				filepath.Join(paths.systemd, "oboard-controller.service"),
				filepath.Join(paths.systemd, "oboard-controller-updater.service"),
				filepath.Join(paths.init, "oboard-controller"),
				filepath.Join(paths.init, "oboard-controller-updater"),
			} {
				writeInstallerTestFile(t, path)
			}

			function := rewriteControllerUninstallPaths(resolver+"\n"+original, paths)
			harness := function + "\nuserdel() { :; }\ngroupdel() { :; }\n" +
				"INSTALLATION_EXISTS=1\nINSTALL_DIR=" + shellQuote(paths.install) + "\n" +
				"OBOARD_PURGE_DATA=" + map[bool]string{false: "0", true: "1"}[test.purge] + "\n" +
				"uninstall_controller unknown\n"
			command := exec.Command("bash", "-c", harness)
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("uninstall failed: %v\n%s", err, output)
			}
			for _, path := range []string{paths.run, paths.systemd, paths.init} {
				if entries, err := os.ReadDir(path); err == nil && len(entries) != 0 {
					t.Errorf("runtime path was not cleared: %s", path)
				}
			}
			for _, path := range []string{
				filepath.Join(paths.install, "oboard-controller"),
				filepath.Join(paths.install, "oboard-controller-updater"),
				filepath.Join(paths.install, "web"),
				filepath.Join(paths.install, "downloads"),
				filepath.Join(paths.install, "tools"),
				filepath.Join(paths.install, "data", "controller-update"),
			} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Errorf("runtime file was not removed: %s", path)
				}
			}
			if _, err := os.Stat(paths.install); test.purge && !os.IsNotExist(err) {
				t.Errorf("purged installation root still exists: %s", paths.install)
			}
			for _, path := range []string{filepath.Join(paths.install, "config", "controller.env"), filepath.Join(paths.install, "data", "oboard.sqlite")} {
				if !test.purge {
					if _, err := os.Stat(path); err != nil {
						t.Errorf("preserved path is missing: %s: %v", path, err)
					}
				}
			}
		})
	}
}

func TestBinaryInstallerFallsBackToDevelopmentRelease(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate repository")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	content, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	fakeBin := t.TempDir()
	fakeCurl := `#!/bin/sh
case "$*" in
  *releases/latest*) exit 22 ;;
  *releases/download/dev/sha256sums.txt*) exit 0 ;;
esac
exit 1
`
	if err := os.WriteFile(filepath.Join(fakeBin, "curl"), []byte(fakeCurl), 0o700); err != nil {
		t.Fatal(err)
	}
	harness := extractShellFunction(t, string(content), "latest_version") + "\nREPO=obrdx/oboard\nlatest_version\n"
	command := exec.Command("bash", "-c", harness)
	command.Env = controllerTestEnv("PATH=" + fakeBin + ":" + os.Getenv("PATH"))
	output, err := command.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "dev" {
		t.Fatalf("development fallback failed: %v\n%s", err, output)
	}
}

func TestSubscriptionRelayInstallerDownloadsFromController(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate repository")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	content, err := os.ReadFile(filepath.Join(root, "internal", "controller", "assets", "install-subscription-relay.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(content)
	for _, fragment := range []string{
		"BASE_URL=${CONTROLLER_URL%/}/downloads",
		"ARCHIVE=oboard-subscription-relay-linux-${ARCH}.tar.gz",
		"download_component \"中继组件\" \"$BASE_URL/$ARCHIVE\"",
		"download_quiet \"$BASE_URL/subscription-relay-sha256s.txt\"",
		"mktemp -d \"$INSTALL_DIR/.update.XXXXXX\"",
		"tar -xzf \"$TMP_DIR/$ARCHIVE\" -C \"$TMP_DIR\" bin/oboard-subscription-relay",
	} {
		if !strings.Contains(script, fragment) {
			t.Errorf("subscription relay installer missing %q", fragment)
		}
	}
	if strings.Contains(script, "mktemp -d /tmp/oboard-subscription-relay.XXXXXX") {
		t.Fatal("subscription relay installer still stages updates under /tmp")
	}
	if strings.Contains(script, "github.com") || strings.Contains(script, "OBOARD_REPO") {
		t.Fatal("subscription relay installer still depends on GitHub releases")
	}

	t.Run("package_subscription_relay_archive_paths", func(t *testing.T) {
		releaseScript, err := os.ReadFile(filepath.Join(root, "scripts", "build-release.sh"))
		if err != nil {
			t.Fatal(err)
		}
		var harness strings.Builder
		harness.WriteString("set -euo pipefail\n")
		for _, fn := range []string{"create_tar_archive", "verify_subscription_relay_archive", "package_subscription_relay"} {
			harness.WriteString(extractShellFunction(t, string(releaseScript), fn))
			harness.WriteByte('\n')
		}

		outDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(outDir, "relay-release"), 0o755); err != nil {
			t.Fatal(err)
		}
		arches := []string{"amd64", "arm64"}
		for _, arch := range arches {
			binDir := filepath.Join(outDir, "bin", "linux-"+arch)
			if err := os.MkdirAll(binDir, 0o755); err != nil {
				t.Fatal(err)
			}
			payload := []byte("#!/bin/sh\necho relay-" + arch + "\n")
			if err := os.WriteFile(filepath.Join(binDir, "oboard-subscription-relay"), payload, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		pkgCmd := exec.Command("bash", "-c", harness.String()+"package_subscription_relay linux amd64\npackage_subscription_relay linux arm64\n")
		pkgCmd.Env = controllerTestEnv("CONTROLLER_DIR="+root, "OUT_DIR="+outDir)
		if output, err := pkgCmd.CombinedOutput(); err != nil {
			t.Fatalf("package_subscription_relay failed: %v\n%s", err, output)
		}

		requiredEntries := []string{
			"bin/oboard-subscription-relay",
			"deploy/systemd/oboard-subscription-relay.service",
			"deploy/systemd/oboard-subscription-relay-updater.service",
			"deploy/openrc/oboard-subscription-relay",
			"deploy/openrc/oboard-subscription-relay-updater",
		}
		for _, arch := range arches {
			archive := filepath.Join(outDir, "relay-release", "oboard-subscription-relay-linux-"+arch+".tar.gz")
			wantPayload := []byte("#!/bin/sh\necho relay-" + arch + "\n")

			fileHandle, err := os.Open(archive)
			if err != nil {
				t.Fatalf("open %s: %v", archive, err)
			}
			gz, err := gzip.NewReader(fileHandle)
			if err != nil {
				_ = fileHandle.Close()
				t.Fatalf("gzip %s: %v", archive, err)
			}
			tr := tar.NewReader(gz)
			seen := map[string]bool{}
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					_ = gz.Close()
					_ = fileHandle.Close()
					t.Fatalf("tar %s: %v", archive, err)
				}
				if hdr.Name == "." || strings.HasPrefix(hdr.Name, "./") || strings.HasPrefix(hdr.Name, "/") || strings.Contains(hdr.Name, "..") {
					t.Errorf("%s contains non-canonical entry %q", archive, hdr.Name)
				}
				seen[hdr.Name] = true
				if hdr.Name == "bin/oboard-subscription-relay" {
					if hdr.Typeflag != tar.TypeReg {
						t.Errorf("%s binary entry type %q is not a regular file", archive, hdr.Typeflag)
					}
					if hdr.Mode&0o111 == 0 {
						t.Errorf("%s binary mode %#o is not executable", archive, hdr.Mode)
					}
					got, err := io.ReadAll(tr)
					if err != nil {
						t.Fatalf("read relay binary from %s: %v", archive, err)
					}
					if !bytes.Equal(got, wantPayload) {
						t.Errorf("%s binary mismatch: got %q, want %q", archive, got, wantPayload)
					}
				}
			}
			_ = gz.Close()
			_ = fileHandle.Close()
			for _, entry := range requiredEntries {
				if !seen[entry] {
					t.Errorf("%s missing exact archive entry %q", archive, entry)
				}
			}

			exactOut, err := exec.Command("tar", "-xOzf", archive, "bin/oboard-subscription-relay").CombinedOutput()
			if err != nil {
				t.Fatalf("tar -xOzf %s bin/oboard-subscription-relay failed: %v\n%s", archive, err, exactOut)
			}
			if !bytes.Equal(exactOut, wantPayload) {
				t.Errorf("tar -xOzf %s mismatch: got %q, want %q", archive, exactOut, wantPayload)
			}

			extractDir := t.TempDir()
			if output, err := exec.Command("tar", "-xzf", archive, "-C", extractDir, "bin/oboard-subscription-relay").CombinedOutput(); err != nil {
				t.Fatalf("managed update tar extraction failed for %s: %v\n%s", archive, err, output)
			}
			extractedBin := filepath.Join(extractDir, "bin", "oboard-subscription-relay")
			info, err := os.Stat(extractedBin)
			if err != nil {
				t.Fatalf("extracted relay binary missing for %s: %v", archive, err)
			}
			if info.Mode()&0o111 == 0 {
				t.Errorf("extracted relay binary is not executable for %s: mode %#o", archive, info.Mode())
			}
		}

		badDir := t.TempDir()
		badArchive := filepath.Join(badDir, "dot-prefixed.tar.gz")
		badStage := filepath.Join(badDir, "stage")
		for _, rel := range requiredEntries {
			dst := filepath.Join(badStage, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dst, []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		createBadCmd := exec.Command("bash", "-c", harness.String()+"create_tar_archive \"$BAD_STAGE\" \"$BAD_ARCHIVE\" .\n")
		createBadCmd.Env = controllerTestEnv("BAD_STAGE="+badStage, "BAD_ARCHIVE="+badArchive)
		if output, err := createBadCmd.CombinedOutput(); err != nil {
			t.Fatalf("failed to create ./-prefixed test archive: %v\n%s", err, output)
		}
		verifyBadCmd := exec.Command("bash", "-c", harness.String()+"verify_subscription_relay_archive \"$BAD_ARCHIVE\"\n")
		verifyBadCmd.Env = controllerTestEnv("BAD_ARCHIVE=" + badArchive)
		if output, err := verifyBadCmd.CombinedOutput(); err == nil {
			t.Fatalf("verify_subscription_relay_archive unexpectedly accepted ./-prefixed archive:\n%s", output)
		}
	})
}

func TestBinaryInstallerBuildsDetectedPanelURLs(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate repository")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	content, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var harness strings.Builder
	for _, name := range []string{"valid_ipv4", "valid_ipv6", "is_private_ipv4", "detect_lan_ip", "detect_public_ip", "controller_base_path", "controller_port", "controller_url", "configured_public_url", "print_controller_urls"} {
		harness.WriteString(extractShellFunction(t, string(content), name))
		harness.WriteByte('\n')
	}
	harness.WriteString("print_controller_urls\n")
	path := filepath.Join(t.TempDir(), "installer-network-test.sh")
	if err := os.WriteFile(path, []byte(harness.String()), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name, lanIP, publicIP string
		wants                 []string
	}{
		{name: "IPv4", lanIP: "192.168.50.10", publicIP: "203.0.113.10", wants: []string{"内网访问：http://192.168.50.10:8443/panel", "公网访问：http://203.0.113.10:8443/panel"}},
		{name: "IPv6", lanIP: "fd00::10", publicIP: "2001:db8::10", wants: []string{"内网访问：http://[fd00::10]:8443/panel", "公网访问：http://[2001:db8::10]:8443/panel"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := exec.Command("bash", path)
			command.Env = controllerTestEnv("OBOARD_ADDR=:8443", "OBOARD_BASE_PATH=/panel", "OBOARD_LAN_IP="+test.lanIP, "OBOARD_PUBLIC_IP="+test.publicIP, "OBOARD_PUBLIC_URL=")
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("URL detection failed: %v\n%s", err, output)
			}
			for _, want := range test.wants {
				if !strings.Contains(string(output), want) {
					t.Errorf("installer output missing %q:\n%s", want, output)
				}
			}
		})
	}

	binDir := t.TempDir()
	fakeIP := "#!/bin/sh\ncase \"$*\" in\n  '-4 route get 1.1.1.1') echo '1.1.1.1 via 10.20.30.1 dev eth0 src 10.20.30.40 uid 0' ;;\n  '-o -4 addr show scope global') echo '2: eth0 inet 10.20.30.40/24 brd 10.20.30.255 scope global eth0' ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(binDir, "ip"), []byte(fakeIP), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "curl"), []byte("#!/bin/sh\necho 198.51.100.20\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", path)
	command.Env = controllerTestEnv("PATH="+binDir+":"+os.Getenv("PATH"), "OBOARD_ADDR=:2787", "OBOARD_BASE_PATH=", "OBOARD_LAN_IP=", "OBOARD_PUBLIC_IP=", "OBOARD_PUBLIC_URL=")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("automatic URL detection failed: %v\n%s", err, output)
	}
	for _, want := range []string{"内网访问：http://10.20.30.40:2787", "公网访问：http://198.51.100.20:2787"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("automatic installer output missing %q:\n%s", want, output)
		}
	}
}

func controllerTestEnv(overrides ...string) []string {
	keys := map[string]bool{}
	for _, value := range overrides {
		key, _, _ := strings.Cut(value, "=")
		keys[key] = true
	}
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if !keys[key] {
			env = append(env, value)
		}
	}
	return append(env, overrides...)
}

type controllerUninstallTestPaths struct {
	install string
	run     string
	systemd string
	init    string
}

func rewriteControllerUninstallPaths(function string, paths controllerUninstallTestPaths) string {
	replacements := [][2]string{
		{"/etc/systemd/system", paths.systemd},
		{"/etc/init.d", paths.init},
		{"/run/oboard", paths.run},
	}
	for _, replacement := range replacements {
		function = strings.ReplaceAll(function, replacement[0], shellQuote(replacement[1]))
	}
	return function
}

func writeInstallerTestFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
}
