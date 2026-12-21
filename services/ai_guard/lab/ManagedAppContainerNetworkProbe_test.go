//go:build windows

package main

import "testing"

func TestFixedUserWorkspace(t *testing.T) {
	run := "20261222T003000Z"
	root := `C:\Users\BettBoxAILab1234abcd\BettBoxAIUserLaunch\` + run
	if got, err := workspaceRoot(run, "", root); err != nil || got != `C:\BettBox-AI-Acceptance\Protocol\`+run {
		t.Fatalf("ordinary fixture root changed: %q %v", got, err)
	}
	if got, err := workspaceRoot(run, root, root); err != nil || got != root {
		t.Fatalf("fixed ordinary-user project rejected: %q %v", got, err)
	}
	for _, value := range []string{
		`C:\Users\Administrator\BettBoxAIUserLaunch\` + run,
		`C:\Users\BettBoxAILab1234abcd\BettBoxAIUserLaunch\..\` + run,
		root + `\extra`, root + "other", `\\server\share\` + run,
	} {
		if _, err := workspaceRoot(run, value, value); err == nil {
			t.Fatalf("ambiguous workspace accepted: %q", value)
		}
	}
	if _, err := workspaceRoot(run, root, root+`\different`); err == nil {
		t.Fatal("a working directory different from the fixed project was accepted")
	}
}
