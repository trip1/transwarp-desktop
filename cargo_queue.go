package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var cargoLocal = errors.New("local file unavailable, changed or unsupported")
var cargoCanceled = errors.New("canceled")

type cargoJob struct {
	Binding, Local, Root, Path, Token, Hash, Status string
	Size, Offset                                    int64
	Download                                        bool
	file                                            string
}

func (c cargo) dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", cargoLocal
	}
	dir := filepath.Join(base, "transwarp", "cargo", c.binding)
	if os.MkdirAll(dir, 0700) != nil {
		return "", cargoLocal
	}
	info, err := os.Lstat(dir)
	real, e := filepath.EvalSymlinks(dir)
	if err != nil || e != nil || real != dir || !info.IsDir() || info.Mode().Perm()&077 != 0 || !owned(info) {
		return "", cargoLocal
	}
	return dir, nil
}
func owned(info os.FileInfo) bool { return int(info.Sys().(*syscall.Stat_t).Uid) == os.Geteuid() }

// Resolve every component in the kernel on every reopen, including retries.
func cargoOpen(path string, flags int) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, cargoLocal
	}
	return os.NewFile(uintptr(fd), path), nil
}
func cargoSource(path string) (*os.File, int64, error) {
	f, e := cargoOpen(path, unix.O_PATH)
	if e != nil {
		return nil, 0, e
	}
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Size() > cargoMax || s.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, 0, cargoLocal
	}
	// O_PATH lets us reject devices and FIFOs before opening anything for I/O.
	fd, e := unix.Open(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	f.Close()
	if e != nil {
		return nil, 0, cargoLocal
	}
	return os.NewFile(uintptr(fd), path), s.Size(), nil
}
func cargoDigest(ctx context.Context, f *os.File, size int64) (string, error) {
	h := sha256.New()
	buf := make([]byte, cargoChunk)
	var n int64
	for n <= size {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		k, e := f.Read(buf)
		h.Write(buf[:k])
		n += int64(k)
		if e == io.EOF && n == size {
			return fmt.Sprintf("%x", h.Sum(nil)), nil
		}
		if e != nil {
			break
		}
	}
	return "", cargoLocal
}
func (j cargoJob) valid(c cargo, dir string) bool {
	if j.Binding != c.binding || j.Size < 0 || j.Size > cargoMax || j.Offset < 0 || j.Offset > j.Size {
		return false
	}
	if j.Status == "done" {
		return j.Offset == j.Size
	}
	if !filepath.IsAbs(j.Local) || filepath.Clean(j.Local) != j.Local || strings.HasPrefix(j.Local+"/", filepath.Dir(dir)+"/") || !cargoHash.MatchString(j.Hash) {
		return false
	}
	if j.Token != "" {
		return j.Download && cargoHash.MatchString(j.Token) && j.Root == "" && j.Path == ""
	}
	return j.Path != "" && cargoValid(j.Root, j.Path)
}

// Acknowledged queue changes must survive more than a worker restart.
func saveCargo(path string, b []byte) error {
	if writeSecret(path, b) != nil {
		return cargoLocal
	}
	for _, p := range []string{path, filepath.Dir(path)} {
		f, e := os.Open(p)
		if e != nil {
			return cargoLocal
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return cargoLocal
		}
	}
	return nil
}
func (j *cargoJob) save() error {
	b, e := json.Marshal(j)
	if e != nil {
		return cargoLocal
	}
	// Progress is advisory: begin and the actual part length determine resume offsets.
	if j.Status != "running" {
		return saveCargo(j.file, b)
	}
	if writeSecret(j.file, b) != nil {
		return cargoLocal
	}
	return nil
}
func (c cargo) enqueue(ctx context.Context, j cargoJob, syncFile bool) error {
	local, root, path, token := j.Local, j.Root, j.Path, j.Token
	if token == "" && (!cargoValid(root, path) || path == "") {
		return cargoPath
	}
	dir, e := c.dir()
	if e != nil {
		return e
	}
	abs, e := filepath.Abs(local)
	if e != nil || !utf8.ValidString(local) || local == "" || strings.Contains("/"+local+"/", "/../") || strings.HasPrefix(abs+"/", filepath.Dir(dir)+"/") {
		return cargoLocal
	}
	var id [16]byte
	rand.Read(id[:])
	name := fmt.Sprintf("%x", id)
	j.Binding, j.Local, j.Status, j.file = c.binding, abs, "queued", filepath.Join(dir, name+".json")
	if j.Download {
		parent, e := cargoOpen(filepath.Dir(abs), unix.O_DIRECTORY|unix.O_RDONLY)
		if e != nil {
			return e
		}
		parent.Close()
		if _, e = os.Lstat(abs); !os.IsNotExist(e) {
			return cargoConflict
		}
		s, e := c.stat(ctx, root, path, token)
		if e != nil {
			return e
		}
		j.Size, j.Hash = s.Size, s.SHA256
	} else {
		f, size, e := cargoSource(abs)
		if e != nil {
			return e
		}
		defer f.Close()
		j.Size = size
		j.Hash, e = cargoDigest(ctx, f, size)
		if e != nil {
			return e
		}
		if syncFile {
			s, e := c.stat(ctx, root, path, "")
			if e == nil {
				if s.Size == size && s.SHA256 == j.Hash {
					return nil
				}
				return cargoConflict
			}
			if e != cargoUnavailable {
				return e
			}
		}
	}
	if e = c.check(ctx); e != nil {
		return e
	}
	if e = j.save(); e != nil {
		return e
	}
	fmt.Println(name)
	return nil
}

func watchCargo(ctx context.Context) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if c, e := activeCargo(); e == nil {
			if err := c.queue(ctx, "run", ""); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "Cargo: check status")
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
func (c cargo) queue(ctx context.Context, op, id string) error {
	dir, err := c.dir()
	if err != nil {
		return err
	}
	// ponytail: one runner per enrollment; use per-job locks if parallelism matters.
	if op == "run" || op == "retry" {
		lock, e := os.Open(dir)
		if e != nil {
			return cargoLocal
		}
		defer lock.Close()
		if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			return errors.New("Cargo runner busy")
		}
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return cargoLocal
	}
	for _, entry := range entries {
		if e = c.check(ctx); e != nil {
			return e
		}
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !wakeID.MatchString(name) || id != "" && id != name {
			continue
		}
		j := cargoJob{file: filepath.Join(dir, entry.Name())}
		info, e := entry.Info()
		if e != nil || !info.Mode().IsRegular() || info.Size() > 65536 || info.Mode().Perm()&077 != 0 || !owned(info) {
			err = cargoLocal
			continue
		}
		b, e := os.ReadFile(j.file)
		if e != nil || json.Unmarshal(b, &j) != nil || !j.valid(c, dir) {
			err = cargoLocal
			continue
		}
		switch op {
		case "status":
			if j.Status != "done" && j.canceled() {
				j.Status = "canceled"
			}
			fmt.Printf("%s %s %d/%d\n", name, j.Status, j.Offset, j.Size)
		case "cancel":
			if j.Status == "done" {
				return errors.New("already completed")
			}
			if saveCargo(j.file+".cancel", nil) != nil {
				return cargoLocal
			}
			return nil
		case "retry":
			if j.Status == "done" {
				return errors.New("already completed")
			}
			if e = os.Remove(j.file + ".cancel"); e != nil && !os.IsNotExist(e) {
				return cargoLocal
			}
			j.Status = "queued"
			return j.save()
		case "run":
			if j.Status == "done" || j.canceled() || j.Status != "queued" && j.Status != "running" && j.Status != "retrying" {
				continue
			}
			if e = j.execute(ctx, c); e != nil {
				err = e
			}
		}
	}
	if id != "" {
		return errors.New("unknown Cargo job")
	}
	return err
}
func (j *cargoJob) canceled() bool { _, e := os.Lstat(j.file + ".cancel"); return !os.IsNotExist(e) }
func (j *cargoJob) execute(parent context.Context, c cargo) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if j.canceled() || c.check(ctx) != nil {
					cancel()
					return
				}
			}
		}
	}()
	var err error
	if j.Download {
		err = j.download(ctx, c)
	} else {
		err = j.upload(ctx, c)
	}
	switch {
	case err == nil:
		j.Status = "done"
		j.Token, j.Path, j.Local, j.Root, j.Hash = "", "", "", "", ""
	case j.canceled():
		j.Status = "canceled"
		err = cargoCanceled
	case ctx.Err() != nil || err == cargoOffline || err == cargoSession:
		j.Status = "retrying"
	default:
		j.Status = err.Error()
	}
	if e := j.save(); e != nil {
		return e
	}
	if err == nil && j.Download {
		os.Remove(j.file + ".part")
	}
	return err
}

type cargoAck struct {
	ID     string
	Offset *int64
	Done   *bool
}

func (j *cargoJob) upload(ctx context.Context, c cargo) error {
	f, size, e := cargoSource(j.Local)
	if e != nil {
		return e
	}
	defer f.Close()
	hash, e := cargoDigest(ctx, f, size)
	if e != nil || hash != j.Hash || size != j.Size {
		return cargoLocal
	}
	var ack cargoAck
	if j.canceled() {
		return cargoCanceled
	}
	if e = c.call(ctx, "POST", "begin", nil, "", map[string]any{"root": j.Root, "path": j.Path, "size": size, "sha256": hash}, &ack); e != nil {
		return e
	}
	id := ack.ID
	buf := make([]byte, cargoChunk)
	expected := int64(-1)
	for {
		if ack.Offset == nil || ack.Done == nil || *ack.Offset < 0 || *ack.Offset > size ||
			*ack.Done != (*ack.Offset == size) || expected >= 0 && *ack.Offset != expected ||
			ack.ID != id || !wakeID.MatchString(id) && !(id == "" && *ack.Done) {
			return badCargo
		}
		j.Offset = *ack.Offset
		if *ack.Done {
			return nil
		}
		j.Status = "running"
		if e = j.save(); e != nil {
			return e
		}
		chunk := buf[:min(cargoChunk, size-j.Offset)]
		if _, e = f.ReadAt(chunk, j.Offset); e != nil {
			return cargoLocal
		}
		if j.canceled() {
			return cargoCanceled
		}
		expected = j.Offset + int64(len(chunk))
		ack = cargoAck{}
		if e = c.call(ctx, "PUT", "write", url.Values{"id": {id}, "offset": {fmt.Sprint(j.Offset)}}, "", chunk, &ack); e != nil {
			return e
		}
	}
}
func (j *cargoJob) download(ctx context.Context, c cargo) error {
	s, e := c.stat(ctx, j.Root, j.Path, j.Token)
	if e != nil {
		return e
	}
	if s.Size != j.Size || s.SHA256 != j.Hash {
		return cargoConflict
	}
	dir, e := cargoOpen(filepath.Dir(j.Local), unix.O_DIRECTORY|unix.O_RDONLY)
	if e != nil {
		return e
	}
	defer dir.Close()
	part := j.file + ".part"
	f, e := os.OpenFile(part, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if e != nil {
		return cargoLocal
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || !owned(info) || info.Mode().Perm()&077 != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return cargoLocal
	}
	j.Offset = info.Size()
	j.Status = "running"
	if j.Offset > j.Size {
		j.Offset = 0
		os.Remove(part)
		return badCargo
	}
	for j.Offset < j.Size {
		if j.canceled() {
			return cargoCanceled
		}
		q := url.Values{"offset": {fmt.Sprint(j.Offset)}}
		if j.Token == "" {
			q.Set("root", j.Root)
			q.Set("path", j.Path)
		}
		var chunk []byte
		if e = c.call(ctx, "GET", "read", q, j.Token, nil, &chunk); e != nil {
			return e
		}
		if len(chunk) == 0 || int64(len(chunk)) > j.Size-j.Offset {
			return badCargo
		}
		if _, e = f.WriteAt(chunk, j.Offset); e != nil {
			return cargoLocal
		}
		j.Offset += int64(len(chunk))
		if e = j.save(); e != nil {
			return e
		}
	}
	// Hash the actual bytes copied into an anonymous inode, then link it without replacing any name.
	fd, e := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return cargoLocal
	}
	out := os.NewFile(uintptr(fd), "cargo")
	defer out.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(out, h), io.LimitReader(f, j.Size+1))
	if e != nil {
		return cargoLocal
	}
	if n != j.Size || fmt.Sprintf("%x", h.Sum(nil)) != j.Hash {
		j.Offset = 0
		os.Remove(part)
		return badCargo
	}
	if out.Sync() != nil {
		return cargoLocal
	}
	if e = c.check(ctx); e != nil {
		return e
	}
	if j.canceled() {
		return cargoCanceled
	}
	if e = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), int(dir.Fd()), filepath.Base(j.Local), unix.AT_SYMLINK_FOLLOW); e == unix.EEXIST {
		return cargoConflict
	} else if e != nil || dir.Sync() != nil {
		return cargoLocal
	}
	return nil
}

// Only descend through directories opened without following symlinks. A scan
// queues files, not directory objects; begin rechecks destinations on the hub.
func (c cargo) syncFolder(ctx context.Context, local, root, path string) error {
	if local == "" || strings.Contains("/"+local+"/", "/../") {
		return cargoLocal
	}
	dir, e := cargoOpen(local, unix.O_DIRECTORY|unix.O_RDONLY)
	if e != nil {
		return e
	}
	defer dir.Close()
	var failed int
	for {
		entries, e := dir.ReadDir(128)
		if e == io.EOF {
			break
		}
		if e != nil {
			return cargoLocal
		}
		for _, entry := range entries {
			if e = c.check(ctx); e != nil {
				return e
			}
			name := entry.Name()
			dest := filepath.Join(path, name)
			src := filepath.Join(local, name)
			switch {
			case !cargoValid(root, dest):
				e = cargoPath
			case entry.IsDir():
				e = c.syncFolder(ctx, src, root, dest)
			case entry.Type().IsRegular():
				e = c.enqueue(ctx, cargoJob{Local: src, Root: root, Path: dest}, true)
			default:
				e = cargoLocal
			}
			if e != nil {
				if e == cargoOffline || e == cargoSession {
					return e
				}
				failed++
				fmt.Fprintln(os.Stderr, "Cargo sync:", e)
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d sync entries skipped due to errors", failed)
	}
	return nil
}
