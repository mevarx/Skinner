package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mevarx/Skinner/internal/ignore"
)

func TestSecurity_PathTraversalPrevention(t *testing.T) {
	wsDir := t.TempDir()
	outsideDir := t.TempDir()

	secretOutside := filepath.Join(outsideDir, "host_secret.txt")
	_ = os.WriteFile(secretOutside, []byte("super_secret_host_data"), 0o644)

	matcher := ignore.NewSensitiveMatcher(nil, nil)

	readTool := &FileReadTool{
		WorkspaceRoot:    wsDir,
		SensitiveMatcher: matcher,
	}
	rArgs, _ := json.Marshal(fileReadArgs{Path: "../" + filepath.Base(outsideDir) + "/host_secret.txt"})
	rRes, err := readTool.Execute(context.Background(), rArgs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(rRes.Error, "escapes workspace") {
		t.Errorf("expected file_read to block traversal, got error: %q", rRes.Error)
	}

	writeTool := &FileWriteTool{
		WorkspaceRoot:    wsDir,
		SensitiveMatcher: matcher,
	}
	wArgs, _ := json.Marshal(fileWriteArgs{
		Path:    "../../../../etc/passwd",
		Content: "root:x:0:0::/root:/bin/bash",
	})
	wRes, err := writeTool.Execute(context.Background(), wArgs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(wRes.Error, "escapes workspace") {
		t.Errorf("expected file_write to block traversal, got error: %q", wRes.Error)
	}

	patchTool := &FilePatchTool{
		WorkspaceRoot:    wsDir,
		SensitiveMatcher: matcher,
	}
	pArgs, _ := json.Marshal(filePatchArgs{
		Path:    secretOutside,
		Find:    "super",
		Replace: "hacked",
	})
	pRes, err := patchTool.Execute(context.Background(), pArgs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(pRes.Error, "escapes workspace") {
		t.Errorf("expected file_patch to block traversal, got error: %q", pRes.Error)
	}

	searchTool := &CodeSearchTool{
		WorkspaceRoot:    wsDir,
		SensitiveMatcher: matcher,
	}
	sArgs, _ := json.Marshal(codeSearchArgs{
		Query: "super_secret",
		Path:  "../",
	})
	sRes, err := searchTool.Execute(context.Background(), sArgs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(sRes.Error, "escapes workspace") {
		t.Errorf("expected code_search to block traversal, got error: %q", sRes.Error)
	}
}

func TestSecurity_SensitiveFilesDenied(t *testing.T) {
	wsDir := t.TempDir()

	sensitiveFiles := []string{
		".env",
		".env.local",
		"id_rsa",
		"id_ed25519",
		"server.key",
		"cert.pem",
		"credentials.json",
		"token.json",
	}

	matcher := ignore.NewSensitiveMatcher(nil, nil)
	readTool := &FileReadTool{WorkspaceRoot: wsDir, SensitiveMatcher: matcher}
	writeTool := &FileWriteTool{WorkspaceRoot: wsDir, SensitiveMatcher: matcher}
	patchTool := &FilePatchTool{WorkspaceRoot: wsDir, SensitiveMatcher: matcher}

	for _, sf := range sensitiveFiles {
		fullPath := filepath.Join(wsDir, sf)
		_ = os.WriteFile(fullPath, []byte("SECRET"), 0o644)

		// Read attempt
		rArgs, _ := json.Marshal(fileReadArgs{Path: sf})
		rRes, _ := readTool.Execute(context.Background(), rArgs)
		if !strings.Contains(rRes.Error, "sensitive file pattern") {
			t.Errorf("expected read of %s to be denied as sensitive, got error: %q", sf, rRes.Error)
		}

		// Write attempt
		wArgs, _ := json.Marshal(fileWriteArgs{Path: sf, Content: "HACKED"})
		wRes, _ := writeTool.Execute(context.Background(), wArgs)
		if !strings.Contains(wRes.Error, "sensitive file pattern") {
			t.Errorf("expected write of %s to be denied as sensitive, got error: %q", sf, wRes.Error)
		}

		// Patch attempt
		pArgs, _ := json.Marshal(filePatchArgs{Path: sf, Find: "SECRET", Replace: "EXPOSED"})
		pRes, _ := patchTool.Execute(context.Background(), pArgs)
		if !strings.Contains(pRes.Error, "sensitive file pattern") {
			t.Errorf("expected patch of %s to be denied as sensitive, got error: %q", sf, pRes.Error)
		}
	}
}

// Preview must not execute; denial must leave the filesystem intact.
func TestSecurity_ApprovalBeforeExecution(t *testing.T) {
	wsDir := t.TempDir()
	targetFile := filepath.Join(wsDir, "target.txt")
	initialContent := "original content"
	_ = os.WriteFile(targetFile, []byte(initialContent), 0o644)

	matcher := ignore.NewSensitiveMatcher(nil, nil)
	writeTool := &FileWriteTool{WorkspaceRoot: wsDir, SensitiveMatcher: matcher}

	previewArgs, _ := json.Marshal(fileWriteArgs{Path: "target.txt", Content: "overwritten content"})
	prev, err := writeTool.Preview(context.Background(), previewArgs)
	if err != nil {
		t.Fatalf("unexpected preview error: %v", err)
	}
	if prev.Diff == "" {
		t.Fatal("expected non-empty diff in preview")
	}

	dataAfterPreview, _ := os.ReadFile(targetFile)
	if string(dataAfterPreview) != initialContent {
		t.Fatalf("preview modified the file! content=%q", string(dataAfterPreview))
	}

	gate := NewApprovalGate()
	gate.OnPresent = func(toolName string, args json.RawMessage, preview string) (bool, error) {
		return false, nil // Denied!
	}

	res, err := gate.WrapExecution(context.Background(), writeTool, previewArgs)
	if err != nil {
		t.Fatalf("unexpected gate error: %v", err)
	}
	if !strings.Contains(res.Output, "denied") {
		t.Errorf("expected denied message, got: %q", res.Output)
	}

	dataAfterDenial, _ := os.ReadFile(targetFile)
	if string(dataAfterDenial) != initialContent {
		t.Fatalf("denial modified the file! content=%q", string(dataAfterDenial))
	}
}

func TestSecurity_ShellExecutionBounded(t *testing.T) {
	wsDir := t.TempDir()
	shellTool := &ShellExecTool{
		WorkspaceRoot:  wsDir,
		Timeout:        2 * time.Second,
		MaxOutputBytes: 64 << 10,
	}

	// Prove cmd.Dir by writing a file into the current directory. Comparing pwd
	// text is not portable: macOS reports /private/var for /var temp roots and
	// Windows can report 8.3 short names (RUNNER~1).
	args, _ := json.Marshal(shellExecArgs{Command: "echo cwd > cwd_probe.txt"})
	res, err := shellTool.Execute(context.Background(), args)
	if err != nil || res.Error != "" {
		t.Fatalf("unexpected error: %v, %s", err, res.Error)
	}
	if _, err := os.Stat(filepath.Join(wsDir, "cwd_probe.txt")); err != nil {
		t.Errorf("shell did not run in the workspace: %v (output %q)", err, res.Output)
	}

	// Use a separate small cap: a temp path can exceed 100 bytes, so a shared
	// cap would truncate the cwd probe before it could be observed.
	boundedTool := &ShellExecTool{
		WorkspaceRoot:  wsDir,
		Timeout:        2 * time.Second,
		MaxOutputBytes: 100,
	}
	argsLong, _ := json.Marshal(shellExecArgs{Command: "echo " + strings.Repeat("A", 500)})
	resLong, _ := boundedTool.Execute(context.Background(), argsLong)
	if !strings.Contains(resLong.Output, "truncated") {
		t.Errorf("expected output truncation, got: %q", resLong.Output)
	}
}

func TestSecurity_CheckSensitiveFileSymlinkBypass(t *testing.T) {
	wsDir := t.TempDir()
	envFile := filepath.Join(wsDir, ".env")
	ignoredFile := filepath.Join(wsDir, "ignored.txt")
	safeFile := filepath.Join(wsDir, "safe.txt")
	ignoreRules := filepath.Join(wsDir, ".skinnerignore")

	for _, f := range []struct {
		path    string
		content string
	}{
		{envFile, "SECRET=1"},
		{ignoredFile, "IGNORED=1"},
		{safeFile, "SAFE=1"},
		{ignoreRules, "ignored.txt\n"},
	} {
		if err := os.WriteFile(f.path, []byte(f.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	envLink := filepath.Join(wsDir, "env_link.txt")
	if err := os.Symlink(".env", envLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	ignoredLink := filepath.Join(wsDir, "ignored_link.txt")
	if err := os.Symlink("ignored.txt", ignoredLink); err != nil {
		t.Fatalf("symlink ignored.txt failed: %v", err)
	}
	safeLink := filepath.Join(wsDir, "safe_link.txt")
	if err := os.Symlink("safe.txt", safeLink); err != nil {
		t.Fatalf("symlink safe.txt failed: %v", err)
	}

	matcher := ignore.NewSensitiveMatcher(ignore.LoadMatcher(wsDir), nil)

	if blocked, reason, err := CheckSensitiveFile(matcher, envLink, false); !blocked || err != nil || !strings.Contains(reason, "sensitive file pattern") {
		t.Errorf("expected symlink to .env to be blocked as sensitive, got blocked=%v reason=%q err=%v", blocked, reason, err)
	}
	if blocked, reason, err := CheckSensitiveFile(matcher, ignoredLink, false); !blocked || err != nil || !strings.Contains(reason, "ignored") {
		t.Errorf("expected symlink to ignored.txt to be blocked as ignored, got blocked=%v reason=%q err=%v", blocked, reason, err)
	}
	if blocked, reason, err := CheckSensitiveFile(matcher, safeLink, false); blocked || err != nil {
		t.Errorf("expected symlink to safe.txt to be allowed, got blocked=%v reason=%q err=%v", blocked, reason, err)
	}
}
