package lab

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const iosCommandInboxLimit = 64 << 10

func iosInbox(dataPath, session string, create bool) (*os.Root, string, error) {
	if !noncePattern.MatchString(session) || !filepath.IsAbs(dataPath) {
		return nil, "", errors.New("owned iOS inbox identity is invalid")
	}
	canonical, err := filepath.EvalSymlinks(dataPath)
	if err != nil || canonical != filepath.Clean(dataPath) {
		return nil, "", errors.New("owned iOS data container is not canonical")
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		return nil, "", errors.New("owned iOS data container is unavailable")
	}
	for _, dir := range []string{"Documents", "Documents/mhk-lab"} {
		if create {
			if err := root.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				root.Close()
				return nil, "", errors.New("owned iOS inbox directory is unavailable")
			}
		}
		info, err := root.Lstat(dir)
		if err != nil {
			if !create && errors.Is(err, os.ErrNotExist) {
				return root, "Documents/mhk-lab/" + session, nil
			}
			root.Close()
			return nil, "", errors.New("owned iOS inbox directory is unsafe")
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			root.Close()
			return nil, "", errors.New("owned iOS inbox directory is unsafe")
		}
	}
	return root, "Documents/mhk-lab/" + session, nil
}

func (d iosSimDriver) writeCommandInbox(ctx context.Context, r *run, cmd []byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	if err := validateIOSCommandInbox(cmd, r.session, r.p.artifactSHA); err != nil {
		return err
	}
	dataPath, found, err := d.containerPath(ctx, r.p.dev.raw, r.p.desc.AppID, "data")
	if err != nil || !found {
		return errors.New("owned iOS data container is unavailable")
	}
	root, dir, err := iosInbox(dataPath, r.session, true)
	if err != nil {
		return err
	}
	defer root.Close()
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	if err := publishIOSCommand(ctx, root, dir, cmd); err != nil {
		return err
	}
	return nil
}

func validateIOSCommandInbox(cmd []byte, session, artifactSHA string) error {
	if len(cmd) == 0 || len(cmd) > iosCommandInboxLimit {
		return errors.New("iOS command inbox size is out of bounds")
	}
	parsed, err := ValidateCommand(cmd, session)
	if err != nil || parsed.ArtifactSHA256 != artifactSHA {
		return errors.New("iOS command inbox binding is invalid")
	}
	return nil
}

func publishIOSCommand(ctx context.Context, root *os.Root, dir string, cmd []byte) error {
	temp := filepath.Join(filepath.Dir(dir), "."+filepath.Base(dir)+".command.tmp")
	final := dir + ".command.json"
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("iOS command inbox has a pending or foreign temporary file")
	}
	written, werr := f.Write(cmd)
	cerr := f.Close()
	if werr != nil || cerr != nil || written != len(cmd) {
		return errors.New("iOS command inbox write failed")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	if err := root.Link(temp, final); err != nil {
		return errors.New("iOS command inbox already contains a pending or foreign command")
	}
	if err := root.Remove(temp); err != nil {
		return errors.New("iOS command inbox temporary cleanup failed")
	}
	return nil
}

func (d iosSimDriver) removeCommandInbox(ctx context.Context, l Lease, dev deviceRef, desc Descriptor) []string {
	dataPath, found, err := d.containerPath(ctx, dev.raw, desc.AppID, "data")
	if err != nil {
		return []string{"cannot locate the owned data container for command inbox cleanup"}
	}
	if !found {
		return nil
	}
	root, dir, err := iosInbox(dataPath, l.SessionID, false)
	if err != nil {
		return []string{"owned command inbox cleanup path is unsafe"}
	}
	defer root.Close()
	var problems []string
	for _, item := range []string{dir + ".command.json", filepath.Join(filepath.Dir(dir), "."+filepath.Base(dir)+".command.tmp")} {
		pathInfo, pathErr := root.Lstat(item)
		if pathErr != nil {
			if errors.Is(pathErr, os.ErrNotExist) {
				continue
			}
			problems = append(problems, "command inbox item could not be inspected")
			continue
		}
		if pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() {
			problems = append(problems, "foreign or wrong-binding command inbox item preserved")
			continue
		}
		f, err := root.Open(item)
		if err != nil {
			problems = append(problems, "command inbox item could not be inspected")
			continue
		}
		info, statErr := f.Stat()
		var raw []byte
		if statErr == nil && info.Mode().IsRegular() && info.Size() <= iosCommandInboxLimit {
			raw, err = io.ReadAll(io.LimitReader(f, iosCommandInboxLimit+1))
		} else {
			err = errors.New("untrusted inbox item")
		}
		f.Close()
		command, validErr := ValidateCommand(raw, l.SessionID)
		if err != nil || validErr != nil || command.ArtifactSHA256 != l.TargetDigest {
			problems = append(problems, "foreign or wrong-binding command inbox item preserved")
			continue
		}
		if err := root.Remove(item); err != nil {
			problems = append(problems, "job-owned command inbox item could not be removed")
		}
	}
	return problems
}
