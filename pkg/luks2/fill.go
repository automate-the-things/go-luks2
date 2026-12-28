// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// keyslotWipeChunk is how much a fill writes per call. It is fixed, so a size
// read from a header never chooses an allocation.
const keyslotWipeChunk = 64 * 1024

// fillChunks writes size bytes to w, one chunk at a time. If prepare is not
// nil, it runs before each write with the chunk to fill in and the number of
// bytes already written; its error stops the fill before that chunk is
// written. A chunk that prepare leaves alone is zeros. Errors are returned as
// they are.
func fillChunks(w io.Writer, size int64, prepare func(chunk []byte, written int64) error) error {
	// The buffer is not wiped afterwards. It holds only what was just written
	// to the device in the clear, never key material.
	buf := make([]byte, keyslotWipeChunk)
	for written := int64(0); written < size; {
		chunk := buf[:min(int64(len(buf)), size-written)]
		if prepare != nil {
			if err := prepare(chunk, written); err != nil {
				return err
			}
		}
		if _, err := w.Write(chunk); err != nil {
			return err
		}
		written += int64(len(chunk))
	}
	return nil
}

// writeRandom writes size bytes of CSPRNG output at the file's current
// position. ctx is checked before each chunk, so a cancellation stops the fill
// between writes.
func writeRandom(ctx context.Context, f *os.File, size int64, cryptoRand io.Reader) error {
	return fillChunks(f, size, func(chunk []byte, written int64) error {
		if err := ctx.Err(); err != nil {
			return &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: fmt.Sprintf("canceled after writing %d of %d bytes", written, size), Err: err}
		}
		if _, err := io.ReadFull(cryptoRand, chunk); err != nil {
			return &errs.Error{Kind: errs.ErrIO, Detail: "failed to generate random fill", Err: err}
		}
		return nil
	})
}

// zeroRange writes size zero bytes at offset and leaves the file's position
// alone. ctx is checked before each chunk, so a cancellation stops the wipe
// between writes.
func zeroRange(ctx context.Context, f *os.File, offset, size int64) error {
	return fillChunks(io.NewOffsetWriter(f, offset), size, func([]byte, int64) error { return ctx.Err() })
}

// writeZeros writes size zero bytes at the file's current position. It takes
// no context: it always runs to the end, so a cancellation cannot leave a
// keyslot area half padded.
func writeZeros(f *os.File, size int64) error {
	return fillChunks(f, size, nil)
}
