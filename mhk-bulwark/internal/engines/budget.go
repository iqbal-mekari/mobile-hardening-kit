package engines

import (
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"time"
)

const outputReadDirBatch = 128

func ensureOutputDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return errors.New("analysis workspace unavailable")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("analysis workspace unavailable")
	}
	return nil
}

func monitorOutput(ctx context.Context, roots []string, stop, finished chan struct{}, limit *int32, cancel context.CancelFunc) {
	defer close(finished)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-ticker.C:
			if err := checkOutputBudget(ctx, roots, stop); err != nil {
				select {
				case <-ctx.Done():
					return
				case <-stop:
					return
				default:
				}
				atomic.StoreInt32(limit, 1)
				cancel()
				return
			}
		}
	}
}

func checkOutputBudget(ctx context.Context, roots []string, stop <-chan struct{}) error {
	var bytes int64
	files, entries := 0, 0
	for _, path := range roots {
		if err := scanStopped(ctx, stop); err != nil {
			return err
		}
		rootInfo, err := os.Lstat(path)
		if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
			return errors.New("output tree unavailable")
		}
		root, err := os.OpenRoot(path)
		if err != nil {
			return errors.New("output tree unavailable")
		}
		openedInfo, err := root.Stat(".")
		if err != nil || !os.SameFile(rootInfo, openedInfo) {
			_ = root.Close()
			return errors.New("output tree changed during scan")
		}
		err = scanOwnedRoot(ctx, root, stop, &bytes, &files, &entries)
		_ = root.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func scanStopped(ctx context.Context, stop <-chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-stop:
		return context.Canceled
	default:
		return nil
	}
}

func scanOwnedRoot(ctx context.Context, root *os.Root, stop <-chan struct{}, bytes *int64, files, entries *int) error {
	type pendingDir struct {
		root  *os.Root
		owned bool
	}
	queue := []pendingDir{{root: root}}
	defer func() {
		for _, pending := range queue {
			if pending.owned {
				_ = pending.root.Close()
			}
		}
	}()
	for len(queue) > 0 {
		if err := scanStopped(ctx, stop); err != nil {
			return err
		}
		last := len(queue) - 1
		current := queue[last]
		queue = queue[:last]
		dir, err := current.root.Open(".")
		if err != nil {
			if current.owned {
				_ = current.root.Close()
			}
			return errors.New("output tree unavailable")
		}
		for {
			if err := scanStopped(ctx, stop); err != nil {
				_ = dir.Close()
				if current.owned {
					_ = current.root.Close()
				}
				return err
			}
			batch, readErr := dir.ReadDir(outputReadDirBatch)
			if len(batch) == 0 && readErr == nil {
				continue
			}
			for _, entry := range batch {
				if err := scanStopped(ctx, stop); err != nil {
					_ = dir.Close()
					if current.owned {
						_ = current.root.Close()
					}
					return err
				}
				*entries++
				if *entries > maxOutputEntries {
					_ = dir.Close()
					if current.owned {
						_ = current.root.Close()
					}
					return errors.New("output entry limit exceeded")
				}
				info, err := current.root.Lstat(entry.Name())
				if err != nil {
					if os.IsNotExist(err) {
						continue
					}
					_ = dir.Close()
					if current.owned {
						_ = current.root.Close()
					}
					return errors.New("output tree entry unavailable")
				}
				if info.Mode()&os.ModeSymlink != 0 {
					_ = dir.Close()
					if current.owned {
						_ = current.root.Close()
					}
					return errors.New("output tree contains a symlink")
				}
				if info.IsDir() {
					child, err := current.root.OpenRoot(entry.Name())
					if err != nil {
						_ = dir.Close()
						if current.owned {
							_ = current.root.Close()
						}
						return errors.New("output tree entry unavailable")
					}
					childInfo, err := child.Stat(".")
					if err != nil || !os.SameFile(info, childInfo) {
						_ = child.Close()
						_ = dir.Close()
						if current.owned {
							_ = current.root.Close()
						}
						return errors.New("output tree entry changed during scan")
					}
					queue = append(queue, pendingDir{root: child, owned: true})
					continue
				}
				if !info.Mode().IsRegular() {
					_ = dir.Close()
					if current.owned {
						_ = current.root.Close()
					}
					return errors.New("output tree contains unsupported file")
				}
				*files++
				*bytes += info.Size()
				if *bytes > maxOutputBytes || *files > maxOutputFiles {
					_ = dir.Close()
					if current.owned {
						_ = current.root.Close()
					}
					return errors.New("output budget exceeded")
				}
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				_ = dir.Close()
				if current.owned {
					_ = current.root.Close()
				}
				return errors.New("output tree unavailable")
			}
			if errors.Is(readErr, io.EOF) || len(batch) < outputReadDirBatch {
				break
			}
		}
		_ = dir.Close()
		if current.owned {
			_ = current.root.Close()
		}
	}
	return nil
}
