package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"

	_ "modernc.org/sqlite"
)

type WalStore struct {
	db *sql.DB
}

func OpenWalStore(path string) (*WalStore, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = FULL;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	schema := `CREATE TABLE IF NOT EXISTS bloch_merkle_wal (
		seq INTEGER PRIMARY KEY,
		nonce INTEGER NOT NULL,
		ciphertext BLOB NOT NULL,
		hmac_tag BLOB NOT NULL,
		prev_tip BLOB NOT NULL,
		curr_tip BLOB NOT NULL
	);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &WalStore{db: db}, nil
}

func (w *WalStore) Append(seq, nonce uint64, ct []byte, tag, prevTip, currTip [64]byte) error {
	_, err := w.db.Exec(
		`INSERT INTO bloch_merkle_wal (seq, nonce, ciphertext, hmac_tag, prev_tip, curr_tip) VALUES (?, ?, ?, ?, ?, ?)`,
		seq, nonce, ct, tag[:], prevTip[:], currTip[:],
	)
	return err
}

func (w *WalStore) VerifyChain() error {
	rows, err := w.db.Query(`SELECT seq, ciphertext, hmac_tag, prev_tip, curr_tip FROM bloch_merkle_wal ORDER BY seq ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()

	var expectedPrev [64]byte
	var expectedSeq uint64 = 1
	for rows.Next() {
		var seq uint64
		var ct, tag, prev, curr []byte
		if err := rows.Scan(&seq, &ct, &tag, &prev, &curr); err != nil {
			return err
		}
		if seq != expectedSeq {
			return fmt.Errorf("sequence gap: expected %d got %d", expectedSeq, seq)
		}
		if !bytes.Equal(prev, expectedPrev[:]) {
			return fmt.Errorf("broken prev_tip link at seq %d", seq)
		}
		var chainInput []byte
		chainInput = append(chainInput, prev...)
		chainInput = append(chainInput, ct...)
		chainInput = append(chainInput, tag...)
		recomputed := Sovereign512Hash(chainInput)
		if !bytes.Equal(curr, recomputed[:]) {
			return errors.New("merkle tip tamper detected")
		}
		copy(expectedPrev[:], curr)
		expectedSeq++
	}
	return rows.Err()
}

func (w *WalStore) Close() error {
	return w.db.Close()
}
