package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
)

// SumWriter is a Writer that hashes what is written to it.
type SumWriter struct {
	Writer
	h hash.Hash
}

// WithSHA256 wraps w to compute the SHA-256 of the file it writes.
func WithSHA256(w Writer) *SumWriter { return &SumWriter{Writer: w, h: sha256.New()} }

func (s *SumWriter) Write(p []byte) (int, error) {
	n, err := s.Writer.Write(p)
	s.h.Write(p[:n])
	return n, err
}

// SHA256 returns the hex SHA-256 of the bytes written so far.
func (s *SumWriter) SHA256() string { return hex.EncodeToString(s.h.Sum(nil)) }
