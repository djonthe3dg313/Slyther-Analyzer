package main

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type TreeEntry struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	SizeBytes int64  `json:"size_bytes"`
	Sha512    string `json:"sha512"`
}

func main() {
	rootDir := "sovereign_stack_v6"
	var entries []TreeEntry
	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == rootDir {
			return err
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		rel, _ := filepath.Rel(rootDir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			entries = append(entries, TreeEntry{
				Path: rel, Kind: "dir", SizeBytes: 0, Sha512: "",
			})
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		sum := sha512.Sum512(data)
		entries = append(entries, TreeEntry{
			Path: rel, Kind: "file", SizeBytes: info.Size(), Sha512: hex.EncodeToString(sum[:]),
		})
		return nil
	})
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	indexPayload := map[string]any{
		"stack":        "sovereign_stack_v6",
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"ipc_mode":     "ZeroShmPureUserspace",
		"entry_count":  len(entries),
		"entries":      entries,
	}
	raw, _ := json.MarshalIndent(indexPayload, "", "  ")
	_ = os.WriteFile(filepath.Join(rootDir, "index", "stack_index.json"), raw, 0644)

	var treeLines []string
	for _, e := range entries {
		if e.Kind == "dir" {
			treeLines = append(treeLines, fmt.Sprintf("[DIR]  %s/", e.Path))
		} else {
			treeLines = append(treeLines, fmt.Sprintf("[FILE] %s (%d bytes) sha512=%s...", e.Path, e.SizeBytes, e.Sha512[:16]))
		}
	}
	_ = os.WriteFile(filepath.Join(rootDir, "trees", "file_tree.txt"), []byte(fmt.Sprintf("%s\n", joinLines(treeLines))), 0644)
	fmt.Printf("indexed_entries=%d\n", len(entries))
}

func joinLines(lines []string) string {
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += l
	}
	return out
}
