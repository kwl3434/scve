package patch

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// Write deb(5) directly into saveArchive's private staging directory. Patch
// each ar member's length in place so even a large payload is streamed.
func (d *debBackup) write(ctx context.Context, file string, size uint64) (err error) {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := io.WriteString(f, "!<arch>\n"); err != nil {
		return err
	}
	if err := arMember(f, "debian-binary", func() error {
		_, err := io.WriteString(f, "2.0\n")
		return err
	}); err != nil {
		return err
	}
	if err := debTar(f, "control.tar.gz", func(tw *tar.Writer) error {
		for _, c := range d.control {
			c.header.Format = tar.FormatGNU
			if err := tw.WriteHeader(c.header); err != nil {
				return err
			}
			if _, err := tw.Write(c.body); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return debTar(f, "data.tar.gz", func(tw *tar.Writer) error {
		written, err := d.data(ctx, tw)
		if err == nil && written != size {
			return os.ErrInvalid
		}
		return err
	})
}

func debTar(f *os.File, name string, write func(*tar.Writer) error) error {
	return arMember(f, name, func() error {
		z := gzip.NewWriter(f)
		tw := tar.NewWriter(z)
		return errors.Join(write(tw), tw.Close(), z.Close())
	})
}

func arMember(f *os.File, name string, write func() error) error {
	start, err := f.Seek(60, io.SeekCurrent)
	if err != nil {
		return err
	}
	if err := write(); err != nil {
		return err
	}
	end, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	size := end - start
	header := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d\x60\n", name, 0, 0, 0, 0100644, size)
	if len(header) != 60 {
		return os.ErrInvalid
	}
	if _, err := f.WriteAt([]byte(header), start-60); err != nil {
		return err
	}
	if size%2 != 0 {
		_, err = io.WriteString(f, "\n")
	}
	return err
}
