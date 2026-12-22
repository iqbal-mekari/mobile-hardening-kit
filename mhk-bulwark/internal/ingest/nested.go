package ingest

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type androidABI struct {
	class   elf.Class
	machine elf.Machine
	arch    string
}

var androidABIs = map[string]androidABI{
	"armeabi":     {elf.ELFCLASS32, elf.EM_ARM, "arm"},
	"armeabi-v7a": {elf.ELFCLASS32, elf.EM_ARM, "arm"},
	"arm64-v8a":   {elf.ELFCLASS64, elf.EM_AARCH64, "aarch64"},
	"x86":         {elf.ELFCLASS32, elf.EM_386, "386"},
	"x86_64":      {elf.ELFCLASS64, elf.EM_X86_64, "x86_64"},
	"riscv64":     {elf.ELFCLASS64, elf.EM_RISCV, "riscv64"},
}

func androidNativeLibraryABI(path string) (string, androidABI, error) {
	parts := strings.Split(path, "/")
	if len(parts) != 3 || parts[0] != "lib" || parts[2] == "" || !strings.HasSuffix(strings.ToLower(parts[2]), ".so") {
		return "", androidABI{}, fmt.Errorf("invalid Android native-library path %q", path)
	}
	abi, ok := androidABIs[parts[1]]
	if !ok {
		return "", androidABI{}, fmt.Errorf("unsupported Android native-library ABI %q", parts[1])
	}
	return parts[1], abi, nil
}

func validateAndroidNativeELF(path, abiName string, abi androidABI, reader io.ReaderAt) (*elf.File, error) {
	image, err := elf.NewFile(reader)
	if err != nil {
		return nil, fmt.Errorf("invalid Android ELF library %q: %w", path, err)
	}
	if image.Type != elf.ET_DYN || image.Class != abi.class || image.Machine != abi.machine {
		_ = image.Close()
		return nil, fmt.Errorf("Android ELF library %q does not match ABI %s", path, abiName)
	}
	return image, nil
}

func inspectAndroidNativeLibrary(path string, data []byte) (CodeImage, error) {
	abiName, abi, err := androidNativeLibraryABI(path)
	if err != nil {
		return CodeImage{}, err
	}
	image, err := validateAndroidNativeELF(path, abiName, abi, bytes.NewReader(data))
	if err != nil {
		return CodeImage{}, err
	}
	if err := image.Close(); err != nil {
		return CodeImage{}, err
	}
	return CodeImage{Path: path, Architectures: []string{abiName}}, nil
}

type nestedBudget struct {
	files int
	bytes int64
}

func materializeNestedLibraries(ctx context.Context, scratch, containerPath, containerHash, splitID, module string, members []member, budget *nestedBudget, out *Inspection) error {
	root, err := os.OpenRoot(scratch)
	if err != nil {
		return err
	}
	defer root.Close()
	containerKey := sha256.Sum256([]byte(containerPath))
	containerPrefix := ".split-content/" + hex.EncodeToString(containerKey[:])
	buf := make([]byte, 32*1024)
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !strings.HasPrefix(m.name, "lib/") || !strings.HasSuffix(strings.ToLower(m.name), ".so") {
			continue
		}
		abiName, abi, err := androidNativeLibraryABI(m.name)
		if err != nil {
			return err
		}
		if budget.files >= MaxFiles || m.size < 0 || m.size > MaxMemberBytes || m.size > MaxExpandedBytes-budget.bytes {
			return errors.New("nested native-library expansion budget exceeded")
		}
		budget.files++
		budget.bytes += m.size
		rel := containerPrefix + "/" + m.name
		diskPath := filepath.FromSlash(rel)
		if err := root.MkdirAll(filepath.Dir(diskPath), 0700); err != nil {
			return err
		}
		dst, err := root.OpenFile(diskPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		src, err := m.file.Open()
		if err != nil {
			_ = dst.Close()
			_ = root.Remove(diskPath)
			return err
		}
		h := sha256.New()
		written, copyErr := copyNestedMember(ctx, dst, src, h, buf, m.size)
		srcErr := src.Close()
		dstErr := dst.Close()
		if copyErr == nil {
			copyErr = srcErr
		}
		if copyErr == nil {
			copyErr = dstErr
		}
		if copyErr != nil {
			_ = root.Remove(diskPath)
			return copyErr
		}
		if written != m.size {
			_ = root.Remove(diskPath)
			return io.ErrUnexpectedEOF
		}
		f, err := root.Open(diskPath)
		if err != nil {
			_ = root.Remove(diskPath)
			return err
		}
		image, elfErr := validateAndroidNativeELF(m.name, abiName, abi, f)
		closeErr := f.Close()
		if elfErr == nil && closeErr != nil {
			elfErr = closeErr
		}
		if elfErr != nil {
			_ = root.Remove(diskPath)
			return elfErr
		}
		if err := image.Close(); err != nil {
			_ = root.Remove(diskPath)
			return err
		}
		out.NestedFiles = append(out.NestedFiles, NestedFile{
			EntryID: m.name, RelativeExtractedPath: rel, ContainerPath: containerPath,
			ContainerSHA256: containerHash, SHA256: hex.EncodeToString(h.Sum(nil)),
			ABI: abiName, SplitID: splitID, Module: module, Architecture: abi.arch, Size: written,
		})
		out.CodeImages = append(out.CodeImages, CodeImage{Path: rel, Architectures: []string{abiName}})
	}
	return nil
}
func materializeSelectedResources(ctx context.Context, scratch, containerPath, containerHash, splitID, module string, members []member, budget *nestedBudget, out *Inspection) error {
	root, err := os.OpenRoot(scratch)
	if err != nil {
		return err
	}
	defer root.Close()
	containerKey := sha256.Sum256([]byte(containerPath))
	prefix := ".split-content/" + hex.EncodeToString(containerKey[:]) + "/resources"
	buf := make([]byte, 32*1024)
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !(strings.HasPrefix(m.name, "assets/") || strings.HasPrefix(m.name, "res/")) {
			continue
		}
		if budget.files >= MaxFiles || m.size < 0 || m.size > MaxMemberBytes || m.size > MaxExpandedBytes-budget.bytes {
			return errors.New("selected resource expansion budget exceeded")
		}
		budget.files++
		budget.bytes += m.size
		rel := prefix + "/" + m.diskPath()
		diskPath := filepath.FromSlash(rel)
		if err := root.MkdirAll(filepath.Dir(diskPath), 0700); err != nil {
			return err
		}
		dst, err := root.OpenFile(diskPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		src, err := m.file.Open()
		if err != nil {
			_ = dst.Close()
			_ = root.Remove(diskPath)
			return err
		}
		h := sha256.New()
		written, copyErr := copyNestedMember(ctx, dst, src, h, buf, m.size)
		srcErr, dstErr := src.Close(), dst.Close()
		if copyErr == nil {
			copyErr = srcErr
		}
		if copyErr == nil {
			copyErr = dstErr
		}
		if copyErr != nil || written != m.size {
			_ = root.Remove(diskPath)
			if copyErr != nil {
				return copyErr
			}
			return io.ErrUnexpectedEOF
		}
		out.SelectedResources = append(out.SelectedResources, SelectedResource{
			EntryID: m.name, RelativeExtractedPath: rel, ContainerPath: containerPath,
			ContainerSHA256: containerHash, SHA256: hex.EncodeToString(h.Sum(nil)),
			SplitID: splitID, Module: module, Size: written,
		})
	}
	return nil
}

func copyNestedMember(ctx context.Context, dst io.Writer, src io.Reader, h hash.Hash, buf []byte, expected int64) (int64, error) {
	w := io.MultiWriter(dst, h)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			if int64(n) > expected-total {
				return total, errors.New("nested native-library size exceeds ZIP metadata")
			}
			written, writeErr := w.Write(buf[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
	}
}

func validateNestedAPK(data []byte) ([]member, error) {
	zr, err := zip.NewReader(bytesReaderAt(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	return validateZip(zr.File)
}
