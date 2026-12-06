package workspace

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// MaxArchiveBytes limits total unpacked workspace size to prevent disk DoS.
	MaxArchiveBytes = 512 << 20 // 512 MiB
)

var defaultSkipDirs = map[string]bool{
	"node_modules": true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"target":       true,
	".next":        true,
	".nuxt":        true,
	".turbo":       true,
	".cache":       true,
}

// PackDir streams a gzipped tar archive of rootDir to w.
// It preserves .git so git diff/status works inside the Pod, while skipping
// heavy regenerable dependency/build directories.
func PackDir(ctx context.Context, rootDir string, w io.Writer) error {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return fmt.Errorf("abs rootDir: %w", err)
	}

	gw := gzip.NewWriter(w)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	return filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == absRoot {
			return nil
		}

		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return err
		}
		if d.IsDir() && defaultSkipDirs[d.Name()] {
			return filepath.SkipDir
		}

		info, err := d.Info()
		if err != nil {
			return err
		}

		var linkTarget string
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, err = os.Readlink(path)
			if err != nil {
				return err
			}
		} else if !info.Mode().IsRegular() && !info.IsDir() {
			// Skip sockets, named pipes, devices.
			return nil
		}

		hdr, err := tar.FileInfoHeader(info, linkTarget)
		if err != nil {
			return fmt.Errorf("tar header %s: %w", rel, err)
		}
		hdr.Name = filepath.ToSlash(rel)

		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("write header %s: %w", rel, err)
		}

		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return fmt.Errorf("open %s: %w", rel, err)
			}
			_, copyErr := io.Copy(tw, f)
			closeErr := f.Close()
			if copyErr != nil {
				return fmt.Errorf("copy %s: %w", rel, copyErr)
			}
			if closeErr != nil {
				return closeErr
			}
		}
		return nil
	})
}

// Unpack extracts a gzipped tar archive into destDir with strict path-traversal
// protection and a maximum unpacked byte budget.
func Unpack(r io.Reader, destDir string) error {
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("abs destDir: %w", err)
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return fmt.Errorf("mkdir destDir: %w", err)
	}

	gr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar header: %w", err)
		}

		target, err := safeJoin(absDest, hdr.Name)
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, fs.FileMode(hdr.Mode)&0o755|0o700); err != nil {
				return fmt.Errorf("mkdir %s: %w", target, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("mkdir parent %s: %w", target, err)
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fs.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return fmt.Errorf("create %s: %w", target, err)
			}
			remaining := MaxArchiveBytes - totalBytes
			if remaining < 0 {
				_ = f.Close()
				return fmt.Errorf("workspace archive exceeds limit of %d bytes", MaxArchiveBytes)
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, remaining+1))
			closeErr := f.Close()
			totalBytes += n
			if totalBytes > MaxArchiveBytes {
				return fmt.Errorf("workspace archive exceeds limit of %d bytes", MaxArchiveBytes)
			}
			if copyErr != nil {
				return fmt.Errorf("extract %s: %w", target, copyErr)
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("disallowed absolute symlink target: %s", hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(target), hdr.Linkname))
			if !strings.HasPrefix(resolved, absDest+string(filepath.Separator)) && resolved != absDest {
				return fmt.Errorf("symlink escapes workspace root: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return fmt.Errorf("symlink %s: %w", target, err)
			}
		}
	}
	return nil
}

func safeJoin(base, rel string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("illegal archive path: %q", rel)
	}
	full := filepath.Join(base, cleaned)
	if full != base && !strings.HasPrefix(full, base+string(filepath.Separator)) {
		return "", fmt.Errorf("archive path escapes root: %q", rel)
	}
	return full, nil
}

// GitDiffAndStatus returns `git status --short` and `git diff` for dir.
// If dir is not a git repository, it returns an informative message.
func GitDiffAndStatus(ctx context.Context, dir string) (status string, diff string, err error) {
	if _, statErr := os.Stat(filepath.Join(dir, ".git")); statErr != nil {
		return "(not a git repository)", "", nil
	}

	statusCmd := exec.CommandContext(ctx, "git", "-C", dir, "status", "--short")
	statusOut, err := statusCmd.CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("git status: %w (%s)", err, strings.TrimSpace(string(statusOut)))
	}

	diffCmd := exec.CommandContext(ctx, "git", "-C", dir, "diff", "HEAD")
	diffOut, err := diffCmd.CombinedOutput()
	if err != nil {
		// Fallback for repos without commits yet.
		diffCmd = exec.CommandContext(ctx, "git", "-C", dir, "diff")
		diffOut, err = diffCmd.CombinedOutput()
		if err != nil {
			return string(statusOut), "", fmt.Errorf("git diff: %w (%s)", err, strings.TrimSpace(string(diffOut)))
		}
	}
	return string(statusOut), string(diffOut), nil
}
