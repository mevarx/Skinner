package sandbox

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/mevarx/Skinner/internal/ignore"
)

var ErrWorkspaceTooLarge = errors.New("sandbox workspace exceeds the offline copy limit")

type copyStats struct {
	Files             int
	Bytes             int64
	SkippedSymlinks   int
	SkippedLargeFiles int
	SkippedBlocked    int
}

// copyWorkspace copies a bounded workspace into a disposable directory. It
// refuses oversized trees, never follows a symlink, and skips version-control
// metadata, ignored/sensitive paths, and files larger than MaxFileBytes. The
// destination is private to the sandbox and removed after the run.
func copyWorkspace(src, dst string, maxFiles int, maxBytes int64, sensitive *ignore.SensitiveMatcher) (copyStats, error) {
	var stats copyStats
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if err := os.MkdirAll(dst, 0o777); err != nil {
		return stats, fmt.Errorf("create sandbox workspace: %w", err)
	}
	if err := os.Chmod(dst, 0o777); err != nil {
		return stats, fmt.Errorf("prepare sandbox workspace: %w", err)
	}
	walkErr := filepath.WalkDir(src, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("read workspace path: %w", walkErr)
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return fmt.Errorf("resolve workspace path: %w", err)
		}
		if rel == "." {
			return nil
		}
		name := strings.ToLower(entry.Name())
		if entry.IsDir() && (name == ".git" || name == ".hg" || name == ".svn") {
			return filepath.SkipDir
		}
		if sensitive != nil {
			if blocked, _ := sensitive.ShouldBlock(path, entry.IsDir()); blocked {
				stats.SkippedBlocked++
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		target := filepath.Join(dst, rel)
		if entry.Type()&os.ModeSymlink != 0 {
			stats.SkippedSymlinks++
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			if err := os.MkdirAll(target, 0o777); err != nil {
				return fmt.Errorf("create sandbox directory: %w", err)
			}
			return os.Chmod(target, 0o777)
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect workspace file: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > MaxFileBytes {
			stats.SkippedLargeFiles++
			return nil
		}
		if stats.Files >= maxFiles {
			return ErrWorkspaceTooLarge
		}
		if stats.Bytes+info.Size() > maxBytes {
			return ErrWorkspaceTooLarge
		}
		if err := copyFile(path, target, info.Size(), info.Mode().Perm()); err != nil {
			return err
		}
		stats.Files++
		stats.Bytes += info.Size()
		return nil
	})
	if walkErr != nil {
		return stats, walkErr
	}
	return stats, nil
}

func copyFile(src, dst string, size int64, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open workspace file: %w", err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o666)
	if err != nil {
		return fmt.Errorf("create sandbox file: %w", err)
	}
	written, copyErr := io.Copy(out, io.LimitReader(in, size))
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("copy workspace file: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close sandbox file: %w", closeErr)
	}
	if written != size {
		return fmt.Errorf("workspace file changed while copying")
	}
	// Make the copy readable by the non-root container user. Preserve only the
	// executable bits, never setuid/setgid, so scripts copied from the workspace
	// still run without granting extra privilege.
	perm := mode & 0o111
	perm |= 0o666
	return os.Chmod(dst, perm)
}
