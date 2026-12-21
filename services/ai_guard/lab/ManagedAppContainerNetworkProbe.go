//go:build windows

// Standalone native probe for the disposable AppContainer experiment.
// Build this file explicitly. It is not part of the production proxy core.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

func main() {
	code := run()
	os.Exit(code)
}

func run() int {
	if os.Getenv("COMPUTERNAME") != "AI-GUARD-PRO" || len(os.Args) != 4 ||
		!regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`).MatchString(os.Args[2]) ||
		!regexp.MustCompile(`^[a-z][a-z0-9-]{0,55}$`).MatchString(os.Args[3]) {
		fmt.Fprintln(os.Stderr, "This native probe requires the disposable protected guest")
		return 20
	}
	mode, runID, label := os.Args[1], os.Args[2], os.Args[3]
	if !regexp.MustCompile(`^(tcp[46]|udp[46]|system-dns|local-tcp|local-udp|proxy|child-same|child-other|child-proxy|control-probe|identity)$`).MatchString(mode) {
		return 20
	}
	contained, packageSid, err := appContainerIdentity()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 20
	}
	executable, err := os.Executable()
	if err != nil {
		return 20
	}
	marker, _ := json.Marshal(map[string]any{
		"started": true, "appcontainer": contained, "appcontainer_sid": packageSid, "executable": executable,
		"pid": os.Getpid(), "mode": mode, "label": label,
	})
	workingDirectory, err := os.Getwd()
	if err != nil {
		return 20
	}
	root, err := workspaceRoot(runID, os.Getenv("BETTBOX_AI_LAB_WORKSPACE"), workingDirectory)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 20
	}
	if err := os.WriteFile(filepath.Join(root, label+".started.json"), marker, 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 20
	}
	if mode == "identity" {
		return 0
	}
	if mode == "child-same" || mode == "child-other" || mode == "child-proxy" {
		child := executable
		if mode != "child-same" {
			child = filepath.Join(filepath.Dir(executable), "ManagedUnlistedChildProbe.exe")
		}
		childMode := "tcp4"
		if mode == "child-proxy" {
			childMode = "proxy"
		}
		command := exec.Command(child, childMode, runID, label)
		// NUL is unavailable to a capability-free AppContainer. Use owned files
		// for all three standard handles so a failed child start is observable.
		input, openErr := os.Create(filepath.Join(root, label+".child-input"))
		if openErr != nil {
			return 20
		}
		defer input.Close()
		output, openErr := os.Create(filepath.Join(root, label+".child-output"))
		if openErr != nil {
			return 20
		}
		defer output.Close()
		command.Stdin, command.Stdout, command.Stderr = input, output, output
		if err := command.Run(); err != nil {
			if exited, ok := err.(*exec.ExitError); ok {
				return exited.ExitCode()
			}
			_ = os.WriteFile(filepath.Join(root, label+".launch-error.txt"), []byte(err.Error()), 0600)
			return 20
		}
		return 0
	}
	if mode == "control-probe" {
		err = os.WriteFile(filepath.Join(`C:\BettBox-AI-Acceptance\AppContainerControl`, runID, label+".attempt"), []byte("owned"), 0600)
	} else if mode == "system-dns" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		addresses, lookupErr := net.DefaultResolver.LookupHost(ctx, label+"."+runID+".bettbox-ai.test")
		err = lookupErr
		if err == nil && len(addresses) == 0 {
			err = fmt.Errorf("no synthetic DNS answer")
		}
	} else {
		network, address := "tcp4", "192.0.2.20:18766"
		switch mode {
		case "tcp6":
			network, address = "tcp6", "[fd00:be77:b0a1::20]:18766"
		case "udp4":
			network, address = "udp4", "192.0.2.20:443"
		case "udp6":
			network, address = "udp6", "[fd00:be77:b0a1::20]:443"
		case "local-tcp":
			address = "127.0.0.1:17891"
		case "local-udp":
			network, address = "udp4", "127.0.0.1:17892"
		case "proxy":
			address = "127.0.0.1:17890"
		}
		var connection net.Conn
		connection, err = net.DialTimeout(network, address, 2*time.Second)
		if err == nil {
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
			reader := bufio.NewReader(connection)
			if mode == "proxy" {
				_, err = fmt.Fprint(connection, "CONNECT 192.0.2.20:18766 HTTP/1.1\r\nHost: 192.0.2.20:18766\r\n\r\n")
				if err == nil {
					var response *http.Response
					response, err = http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
					if err == nil && response.StatusCode != http.StatusOK {
						err = fmt.Errorf("fixed proxy CONNECT status %d", response.StatusCode)
					}
				}
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 10
			}
			if network == "tcp4" || network == "tcp6" {
				_, err = fmt.Fprintln(connection, label)
				if err == nil {
					var reply string
					reply, err = reader.ReadString('\n')
					if err == nil && reply != "OK:"+label+"\n" {
						err = fmt.Errorf("unexpected TCP echo")
					}
				}
			} else {
				_, err = connection.Write([]byte(label))
				if err == nil {
					buffer := make([]byte, 256)
					var count int
					count, err = connection.Read(buffer)
					if err == nil && string(buffer[:count]) != "OK:"+label {
						err = fmt.Errorf("unexpected UDP echo")
					}
				}
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 10
	}
	fmt.Println("received=" + label)
	return 0
}

func workspaceRoot(runID, workspace, workingDirectory string) (string, error) {
	if workspace == "" {
		return filepath.Join(`C:\BettBox-AI-Acceptance\Protocol`, runID), nil
	}
	pattern := `^C:\\Users\\BettBoxAILab[0-9a-f]{8}\\BettBoxAIUserLaunch\\` + regexp.QuoteMeta(runID) + `$`
	if !regexp.MustCompile(pattern).MatchString(workspace) || workspace != workingDirectory {
		return "", fmt.Errorf("unexpected ordinary-user fixture workspace")
	}
	return workspace, nil
}

func appContainerIdentity() (bool, string, error) {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	var token syscall.Handle
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return false, "", err
	}
	if ok, _, callErr := advapi.NewProc("OpenProcessToken").Call(uintptr(process), 8, uintptr(unsafe.Pointer(&token))); ok == 0 {
		return false, "", callErr
	}
	defer syscall.CloseHandle(token)
	var value, length uint32
	if ok, _, callErr := advapi.NewProc("GetTokenInformation").Call(uintptr(token), 29,
		uintptr(unsafe.Pointer(&value)), 4, uintptr(unsafe.Pointer(&length))); ok == 0 {
		return false, "", callErr
	}
	if value == 0 {
		return false, "", nil
	}
	if ok, _, callErr := advapi.NewProc("GetTokenInformation").Call(uintptr(token), 31,
		0, 0, uintptr(unsafe.Pointer(&length))); ok != 0 || callErr != syscall.ERROR_INSUFFICIENT_BUFFER {
		return false, "", fmt.Errorf("package SID size query failed: %v", callErr)
	}
	if length < uint32(unsafe.Sizeof(uintptr(0))) || length > 4096 {
		return false, "", fmt.Errorf("unexpected package SID token length %d", length)
	}
	buffer := make([]byte, length)
	if ok, _, callErr := advapi.NewProc("GetTokenInformation").Call(uintptr(token), 31,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(&length))); ok == 0 {
		return false, "", callErr
	}
	sid := *(**syscall.SID)(unsafe.Pointer(&buffer[0]))
	if sid == nil {
		return false, "", fmt.Errorf("contained token has no package SID")
	}
	packageSid, err := sid.String()
	runtime.KeepAlive(buffer)
	return true, packageSid, err
}
